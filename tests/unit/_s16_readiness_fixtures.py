"""Shared stub-free Subprojeto-15 cutover closure and registry fixtures for S16 unit and CLI tests."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import datetime
import hashlib
from pathlib import Path
from typing import Any

import pytest

from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.application.gate4_cutover_verification import ExpectedGate4VerifierIdentity
from smart_ads.application.incident_rollback_verification import S16_INCIDENT_ROLLBACK_ROLE_KEYS
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity, compute_manifest_derived_digests, compute_profile_inventory_digest
from smart_ads.application.retention_service import _head_pinned_object_refs, build_retention_root, compute_retention_reachability_graph
from smart_ads.application.stabilization_verification import S16_COMPLETION_RETENTION_ROLE_KEYS, S16_INCIDENT_EXEMPTION_ROLE_KEYS, S16_STABILIZATION_ROLE_KEYS
from smart_ads.contracts import ArtifactLocator, ConsumerDeploymentReadback, IncidentRollbackTarget
from smart_ads.contracts.consumer import ConsumerFeatureFlagContract, TripartiteConsumerSide, TripartiteGitArtifactRef, TripartiteTarget, compute_consumer_contract_digest
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, RetentionRootAdmissionTarget, sort_artifact_locators
from smart_ads.contracts.gate4_cutover import CutoverExecutionResult
from smart_ads.contracts.git_provenance import compute_git_blob_oid
from smart_ads.contracts.jcs import ADR_DATA_DOMAIN_PREFIXES, P1Integrity, canonicalize_jcs, domain_jcs_sha256, jcs_sha256, p1_content_digest
from smart_ads.contracts.readiness_manifest import MigrationManifest
from smart_ads.contracts.retention import (RetentionRoot, RetentionRootAdmissionProof, RetentionRootAdmissionResult, RetentionRootSetCasReceipt, RetentionRootSetCasRequestProjection, RetentionRootSetHead)
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord
from smart_ads.contracts.schemas import AdmittedCollection, CollectionResult, PURPOSE_REQUIRED_EFFECT_ROLES, PurposePrerequisiteLocators, TransportOutcome
from smart_ads.contracts.seam import SeamParityRecord
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet
from smart_ads.domain.registry import PrivateRegistrySnapshot
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.governance import _pr45_pr4_fixtures as pr4, _pr45_pr5_fixtures as pr5w, _pr45_pr5_seam_fixtures as seam, _s14_cli_fixtures as s14, _s15_pass_upstream as up, _s15_pass_world as s15w
from tests.governance._pr45_fixtures import all_pr45_actions, build_key_registry_entry
from tools.governance import p1 as gov_p1

S16_ALL_SIGNER_NAMES: tuple[str, ...] = tuple(dict.fromkeys((
    *S16_STABILIZATION_ROLE_KEYS, *S16_INCIDENT_ROLLBACK_ROLE_KEYS,
    "trust_anchor", "decomposition_owner", "decomposition_head_service",
    "security_owner", "build_provenance_verifier", "build_boundary_verifier", "security_verifier",
    "7a_verifier", "independent_7a_verifier", "gov1_convergence_verifier", "provider_port_policy_owner",
    "private_registry_publisher", "git_provenance_verifier", "retention_root_set_service", "retention_authority", "retention_executor",
    "clock", "capability_registry_authority", "consumer_routing_verifier", *up.ROLE_NAMES,
)))

_E_AUTH, _E_RESV, _E_EXE, _E_CONS, _E_PRF = (
    "smart_ads/authorization_receipt/v1", "smart_ads/authorization_reservation_record/v1",
    "smart_ads/execution_receipt/v1", "smart_ads/authorization_consumption_record/v1", "smart_ads/effect_proof/v1",
)
_SA = "smart_ads/"
_SHARED_ACTIONS = (
    "workload_identity_provision", "deployment_config_apply", "provider_call_7b_candidate", "provider_call_7b_reference",
    "provider_operational_read", "shadow_mode_enable", "rollback_toggle", "readiness_attestation_sign", "cutover_execution", "incident_rollback", "retention_root_admission", "retention_release",
)
S16_ROLE_ACTIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "cutover_authorizer": ((_E_AUTH, "cutover_execution"),), "incident_rollback_authorizer": ((_E_AUTH, "incident_rollback"),),
    "reservation_service": tuple((_E_RESV, a) for a in _SHARED_ACTIONS), "consumption_ledger": tuple((_E_CONS, a) for a in _SHARED_ACTIONS),
    "retention_root_set_service": ((_SA + "retention_root_set_head/v1", "sign"), (_SA + "retention_root_set_cas_receipt/v1", "sign")),
    "retention_authority": ((_SA + "retention_root/v1", "sign"), (_E_AUTH, "retention_root_admission"), (_E_AUTH, "retention_release"), (_SA + "retention_root_admission_proof/v1", "sign"), (_SA + "retention_release_proof/v1", "sign")),
    "retention_executor": ((_E_EXE, "retention_root_admission"), (_E_EXE, "retention_release"), (_SA + "retention_root_admission_result/v1", "sign"), (_SA + "retention_release_result/v1", "sign")),
    "readiness_builder": (*((_E_PRF, a) for a in _SHARED_ACTIONS), (_SA + "migration_manifest/v1", "sign")),
    "cutover_executor": ((_E_EXE, "cutover_execution"), (_SA + "cutover_execution_result/v1", "sign")),
    "rollback_executor": ((_E_EXE, "incident_rollback"), (_SA + "incident_rollback_result/v1", "sign")),
    "readiness_validator": ((_SA + "manifest_validation_record/v1", "sign"), (_SA + "readiness_attestation_payload/v1", "sign")),
    "readiness_authorizer": tuple((_E_AUTH, a) for a in ("readiness_attestation_sign", "deployment_config_apply", "workload_identity_provision", "provider_call_7b_candidate", "provider_call_7b_reference")),
    "readiness_attestation_executor": ((_E_EXE, "readiness_attestation_sign"),), "readiness_attestor": ((_SA + "readiness_attestation/v1", "sign"),),
    "deployment_verifier": ((_E_EXE, "deployment_config_apply"), (_SA + "deployment_config_execution_result/v1", "sign")),
    "workload_identity_verifier": ((_E_EXE, "workload_identity_provision"), (_SA + "workload_identity_execution_result/v1", "sign")),
    "delivery_decision_owner": ((_SA + "gate2_approval_receipt/v1", "gate2_approve"), (_SA + "delivery_mode_decision_receipt/v1", "delivery_mode_decide")),
    "trust_anchor": ((_SA + "key_authorization_registry/v1", "registry_issue"), (_SA + "gate2_authority_policy/v1", "policy_issue"), (_SA + "protected_merge_evidence/v1", "merge_evidence_issue"), (_SA + "migration_run_context/v1", "run_context_initialize"), (_SA + "legacy_step2_implementation_evidence/v1", "legacy_step2_evidence_resolve"), (_SA + "artifact_contract_inventory/v1", "contract_inventory_issue"), (_SA + "current_key_state/v1", "current_key_state_issue"), (_SA + "current_key_state_head/v1", "current_key_state_head_issue")),
    "decomposition_owner": ((_SA + "decomposition_manifest/v1", "decomposition_manifest_issue"),), "decomposition_head_service": ((_SA + "decomposition_manifest_head/v1", "decomposition_head_publish"),),
    "security_owner": ((_SA + "sealed_sandbox_profile/v1", "sealed_sandbox_profile_issue"),), "build_provenance_verifier": ((_SA + "wheel_build_provenance/v1", "wheel_build_provenance_issue"),),
    "build_boundary_verifier": ((_SA + "wheel_boundary_report/v1", "wheel_boundary_report_issue"),), "security_verifier": ((_SA + "mcp_rejection_matrix_report/v1", "mcp_rejection_matrix_report_issue"),),
    "7a_verifier": ((_SA + "negative_security_test_report/v1", "negative_security_test_report_issue"),), "independent_7a_verifier": ((_SA + "certification_7a_record/v1", "certification_7a_record_issue"),),
    "gov1_convergence_verifier": ((_SA + "gov1_convergence_record/v1", "gov1_convergence_record_issue"),), "provider_port_policy_owner": ((_SA + "pipeboard_phase1_contract/v1", "pipeboard_phase1_contract_issue"),),
    "private_registry_publisher": ((_SA + "expected_resource_inventory/v1", "expected_resource_inventory_issue"),), "git_provenance_verifier": ((_SA + "git_artifact_provenance/v1", "git_artifact_provenance_issue"),),
    "gate4_policy_owner": ((_SA + "gate4_freshness_profile/v1", "sign"),), "gate4_verifier": ((_SA + "gate4_verification_record/v1", "sign"),),
    "certification_head_service": ((_SA + "live_certification_head/v1", "sign"),),
    "certification_transition_authority": ((_SA + "live_certification_certificate/v1", "sign"), (_SA + "live_certification_transition/v1", "sign")),
    "monitoring_verifier": ((_SA + "stabilization_hour_bucket/v1", "sign"),), "stabilization_verifier": ((_SA + "stabilization_period_completion_record/v1", "sign"),),
    "toggle_executor": ((_SA + "rollback_toggle_event/v1", "incident_rollback"),),
    "hermes_runtime": ((_SA + "feature_flag_ack_record/v1", "incident_rollback"), (_SA + "feature_flag_readback_record/v1", "incident_rollback")),
    "routing_runtime": ((_SA + "rollback_drain_record/v1", "incident_rollback"),),
    "rollback_verifier": ((_SA + "rollback_prestate_record/v1", "incident_rollback"), (_SA + "rollback_query_log/v1", "incident_rollback"), (_SA + "incident_rollback_receipt/v1", "sign")),
    "hermes_deployment_surface_verifier": ((_SA + "consumer_deployment_readback/v1", "sign"),), "protected_release_verifier": ((_SA + "legacy_seam_release/v1", "sign"),),
    "clock": ((_SA + "clock_attestation/v1", "sign"),), "capability_registry_authority": ((_SA + "capability_invalidation_transition/v1", "sign"),),
    "registry_publisher": ((_SA + "private_registry_snapshot/v1", "private_registry_snapshot_issue"),),
    "consumer_routing_verifier": ((_SA + "consumer_feature_flag_contract/v1", "sign"), (_SA + "ibvi_ads_delegation_contract/v1", "sign")),
    "candidate_execution": ((_E_EXE, "provider_call_7b_candidate"), (_SA + "native_request_projection/v1", "sign")), "reference_execution": ((_E_EXE, "provider_call_7b_reference"), (_SA + "native_request_projection/v1", "sign")),
    "certification_7b_record": ((_SA + "certification_7b_record/v1", "sign"),),
    "shadow_authorizer": ((_E_AUTH, "shadow_mode_enable"),), "shadow_executor": ((_E_EXE, "shadow_mode_enable"), (_SA + "shadow_mode_activation_result/v1", "sign")),
    "rb_authorizer": ((_E_AUTH, "rollback_toggle"),), "rb_consumer_routing_verifier": ((_SA + "rollback_toggle_result/v1", "sign"),),
    "rb_toggle_executor": ((_E_EXE, "rollback_toggle"), (_SA + "rollback_toggle_event/v1", "rollback_test")),
    "rb_hermes_runtime": ((_SA + "feature_flag_ack_record/v1", "rollback_test"), (_SA + "feature_flag_readback_record/v1", "rollback_test")),
    "rb_routing_runtime": ((_SA + "rollback_drain_record/v1", "rollback_test"),),
    "rb_rollback_verifier": ((_SA + "rollback_prestate_record/v1", "rollback_test"), (_SA + "rollback_query_log/v1", "rollback_test"), (_SA + "rollback_test_receipt/v1", "sign")),
}
_UPSTREAM_FULL_ACTIONS: tuple[tuple[str, str], ...] = tuple((s, a) for s in (_E_AUTH, _E_RESV, _E_EXE, _E_CONS, _E_PRF) for a in (
    *_SHARED_ACTIONS, "retention_release", "retention_root_admission",
))


def build_s16_registry_entries(
    keys: Mapping[str, Any], *, key_until: Mapping[str, str] | None = None, key_from: Mapping[str, str] | None = None,
    role_overrides: Mapping[str, str] | None = None, action_overrides: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
) -> list[dict[str, Any]]:
    """Build least-privilege S16 role entries plus explicit S15 upstream & D4 historical entries."""
    until, v_from, roles, acts = key_until or {}, key_from or {}, role_overrides or {}, action_overrides or {}
    generic_acts = (*all_pr45_actions(), *_UPSTREAM_FULL_ACTIONS)
    return [build_key_registry_entry(key_id=k.key_id, raw32=k.raw32, actions=acts.get(name, S16_ROLE_ACTIONS.get(name, generic_acts)), role=roles.get(name, "gate2_approver" if name == "delivery_decision_owner" else name), valid_from_utc=v_from.get(name, "2025-01-01T00:00:00Z"), valid_until_utc=until.get(name, "2028-01-01T00:00:00Z")) for name, k in keys.items()]


_SCHEMA_SIGNER_ROLE = {f"{_SA}{k}": v for k, v in {
    "clock_attestation/v1": "clock", "consumer_deployment_readback/v1": "hermes_deployment_surface_verifier",
    "consumer_feature_flag_contract/v1": "consumer_routing_verifier", "ibvi_ads_delegation_contract/v1": "consumer_routing_verifier",
    "deployment_config_execution_result/v1": "deployment_verifier", "legacy_seam_release/v1": "protected_release_verifier",
    "private_registry_snapshot/v1": "registry_publisher", "gate2_authority_policy/v1": "trust_anchor",
    "protected_merge_evidence/v1": "trust_anchor", "migration_run_context/v1": "trust_anchor",
    "legacy_step2_implementation_evidence/v1": "trust_anchor", "gate2_approval_receipt/v1": "delivery_decision_owner",
    "delivery_mode_decision_receipt/v1": "delivery_decision_owner", "decomposition_manifest/v1": "decomposition_owner",
    "decomposition_manifest_head/v1": "decomposition_head_service", "sealed_sandbox_profile/v1": "security_owner",
    "wheel_build_provenance/v1": "build_provenance_verifier", "wheel_boundary_report/v1": "build_boundary_verifier",
    "mcp_rejection_matrix_report/v1": "security_verifier", "negative_security_test_report/v1": "7a_verifier",
    "certification_7a_record/v1": "independent_7a_verifier", "gov1_convergence_record/v1": "gov1_convergence_verifier",
    "pipeboard_phase1_contract/v1": "provider_port_policy_owner", "expected_resource_inventory/v1": "private_registry_publisher",
    "git_artifact_provenance/v1": "git_provenance_verifier", "retention_root/v1": "retention_authority", "retention_root_set_head/v1": "retention_root_set_service",
    "retention_root_set_cas_receipt/v1": "retention_root_set_service", "retention_root_admission_result/v1": "retention_executor", "retention_root_admission_proof/v1": "retention_authority",
}.items()}


def s16_nested_pins(keys: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """Return nested S13/S14/7B pin mappings for S16 verifiers from a seeded S16 keyring."""
    ids = {name: k.key_id for name, k in keys.items()}
    return {
        "rollback_role_key_ids": {r: ids[r if r in up.SHARED_ROLLBACK else f"rb_{r}"] for r in s14.ROLLBACK_ROLE_KEYS},
        "shadow_operator_key_ids": {up.OPERATOR: ids["shadow_operator"]},
        "shadow_effect_key_ids": {slot: ids[role] for slot, role in up.SHADOW_EFFECT.items()},
        "cert_7b_role_key_ids": {r: ids[r] for r in up.S15_CERT_7B_ROLE_KEYS},
        "cert_7b_algorithm_digests": dict(up.ALGOS),
    }


def s16_inc_pins(keys: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """Return pinned incident-exemption role keys required by completion verification."""
    return {"incident_role_key_ids": {r: keys[r].key_id for r in S16_INCIDENT_EXEMPTION_ROLE_KEYS}}
def s16_ret_pins(keys: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """Return pinned completion-retention role keys required by completion verification."""
    return {"retention_role_key_ids": {r: keys[r].key_id for r in S16_COMPLETION_RETENTION_ROLE_KEYS}}
def s16_identity_pins(*, as_dict: bool = False) -> dict[str, Any]:
    g4 = dict(s15w.G4_ID) if as_dict else ExpectedGate4VerifierIdentity(**s15w.G4_ID)
    va = (*s15w.IDENTITY, compute_profile_inventory_digest())
    val = dict(zip(("binary_digest", "build_digest", "source_digest", "profile_inventory_digest"), va)) if as_dict else ExpectedValidatorIdentity(*va)
    return {"expected_gate4_verifier_identity": g4, "expected_validator_identity": val}
def _emit_ret_adm_proof(
    store: Any, sign_fn: Any, cell_ref: str, run_loc: ArtifactLocator, b_head_loc: ArtifactLocator,
    a_head_loc: ArtifactLocator, admitted: tuple[ArtifactLocator, ...], ts: str, tag: str, ep: int,
    head_signer: str, root_signer: str,
) -> ArtifactLocator:
    codec = StdlibParquetLandingCodec()
    b_hd = RetentionRootSetHead.from_dict(store.get_json_artifact(b_head_loc), require_signed=False)
    a_hd = RetentionRootSetHead.from_dict(store.get_json_artifact(a_head_loc), require_signed=False)
    _, b_dig = _head_pinned_object_refs(b_hd, store=store, parquet_codec=codec, require_signed=False)
    _, a_dig = _head_pinned_object_refs(a_hd, store=store, parquet_codec=codec, require_signed=False)
    adm_refs = compute_retention_reachability_graph(admitted, store=store, parquet_codec=codec).reachable_object_refs
    exp_utc = (datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")) + datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    subj = RetentionRootAdmissionTarget(run_loc, cell_ref, b_head_loc, b_hd.head_epoch, b_head_loc.content_digest, admitted, adm_refs, b_dig, a_dig, a_hd.root_set_digest).to_dict()
    nonce, lin = f"nonce:ret:{tag}:{ep}", f"lin:ret:{tag}:{ep}"
    auth = sign_fn({"$schema": AuthorizationReceipt.SCHEMA, "migration_run_context_locator": run_loc.to_dict(), "action": "retention_root_admission", "dag_slot": "retention_root_admission_effect_proof", "authorization_id": f"auth:ret:{tag}:{ep}", "subject": subj, "parameters_digest": "sha256:" + "d" * 64, "predecessor_locators": [p.to_dict() for p in sort_artifact_locators((b_head_loc, run_loc, *admitted), field_name="ap")], "approving_principal_ref": "principal:ret-01", "single_use_nonce": nonce, "issued_at_utc": ts, "valid_until_utc": exp_utc}, root_signer)
    resv = sign_fn({"$schema": AuthorizationReservationRecord.SCHEMA, "reservation_id": f"resv:ret:{tag}:{ep}", "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "single_use_nonce": nonce, "action": "retention_root_admission", "dag_slot": "retention_root_admission_effect_proof", "subject": subj, "reservation_status": "reserved", "in_doubt_reason": None, "reserved_at_utc": ts}, "reservation_service")
    proj = RetentionRootSetCasRequestProjection("admit_roots", b_hd.head_epoch, b_head_loc.content_digest, admitted, a_hd.root_set_digest).to_dict()
    cas_l = sign_fn({"$schema": RetentionRootSetCasReceipt.SCHEMA, "cas_receipt_id": f"cas:ret:{tag}:{ep}", "cell_ref": cell_ref, "operation": "admit_roots", "cas_request_projection": proj, "expected_old_head_locator": b_head_loc.to_dict(), "expected_old_head_digest": b_head_loc.content_digest, "expected_old_epoch": b_hd.head_epoch, "committed_new_head_locator": a_head_loc.to_dict(), "committed_new_head_digest": a_head_loc.content_digest, "committed_new_epoch": a_hd.head_epoch, "cas_status": "committed", "cas_linearization_id": lin, "committed_at_utc": ts}, head_signer)
    res_l = sign_fn({"$schema": RetentionRootAdmissionResult.SCHEMA, "migration_run_context_locator": run_loc.to_dict(), "cell_ref": cell_ref, "cas_receipt_locator": cas_l.to_dict(), "cas_receipt_digest": cas_l.content_digest, "cas_linearization_id": lin, "before_head_locator": b_head_loc.to_dict(), "before_head_digest": b_head_loc.content_digest, "after_head_locator": a_head_loc.to_dict(), "after_head_digest": a_head_loc.content_digest, "admitted_root_locators": [x.to_dict() for x in admitted], "admitted_object_refs": list(adm_refs), "observed_status": "admitted", "completed_at_utc": ts}, "retention_executor")
    ex = sign_fn({"$schema": ExecutionReceipt.SCHEMA, "execution_id": f"exec:ret:{tag}:{ep}", "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "single_use_nonce": nonce, "action": "retention_root_admission", "dag_slot": "retention_root_admission_effect_proof", "subject": subj, "execution_status": "succeeded", "action_result_locator": res_l.to_dict(), "executed_at_utc": ts}, "retention_executor")
    cn = sign_fn({"$schema": AuthorizationConsumptionRecord.SCHEMA, "consumption_id": f"cons:ret:{tag}:{ep}", "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(), "execution_locator": ex.to_dict(), "single_use_nonce": nonce, "action": "retention_root_admission", "dag_slot": "retention_root_admission_effect_proof", "consumption_status": "consumed", "consumed_at_utc": ts}, "consumption_ledger")
    ef = sign_fn({"$schema": EffectProof.SCHEMA, "effect_proof_id": f"efp:ret:{tag}:{ep}", "migration_run_context_locator": run_loc.to_dict(), "action": "retention_root_admission", "dag_slot": "retention_root_admission_effect_proof", "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "execution_locator": ex.to_dict(), "consumption_locator": cn.to_dict(), "action_result_locator": res_l.to_dict(), "verified_at_utc": ts}, "readiness_builder")
    return sign_fn({"$schema": RetentionRootAdmissionProof.SCHEMA, "migration_run_context_locator": run_loc.to_dict(), "cell_ref": cell_ref, "effect_proof_locator": ef.to_dict(), "admission_result_locator": res_l.to_dict(), "cas_receipt_locator": cas_l.to_dict(), "before_head_locator": b_head_loc.to_dict(), "after_head_locator": a_head_loc.to_dict(), "admitted_root_locators": [x.to_dict() for x in admitted], "admitted_object_refs": list(adm_refs), "before_reachability_graph_digest": b_dig, "after_reachability_graph_digest": a_dig, "verified_at_utc": ts}, root_signer)
def make_completion_retention_head(
    store: Any, sign_fn: Any, keys: Mapping[str, Any], reg_loc: ArtifactLocator, *, cell_ref: str = "cell:cell-01",
    run_loc: ArtifactLocator, comp_loc: ArtifactLocator, issued_at_utc: str, observed: tuple[ArtifactLocator, ...] = (),
    tag: str = "s16", pred_loc: ArtifactLocator | None = None, epoch: int = 1, gen_issued_at_utc: str = "2026-09-01T00:00:00Z",
    head_signer: str = "retention_root_set_service", root_signer: str = "retention_authority", extra_roots: tuple[ArtifactLocator, ...] = (),
    comp_root_loc: ArtifactLocator | None = None, emit_proof: bool = True,
) -> tuple[ArtifactLocator, ArtifactLocator]:
    """Build signed `RetentionRoot`(s), epoch-linked `RetentionRootSetHead`, and committed `RetentionRootAdmissionProof`."""
    gen_loc = pred_loc or sign_fn(RetentionRootSetHead(f"head:{tag}:g", cell_ref, 0, (), None, gen_issued_at_utc).to_dict(), head_signer)
    integ = P1Integrity(keys[root_signer].key_id, reg_loc)
    tgts = (*(() if comp_root_loc is not None else (("comp", comp_loc),)), *((f"obs{i}", x) for i, x in enumerate(observed)))
    built = tuple(sign_fn(build_retention_root(root_id=f"root:{tag}:{k}", cell_ref=cell_ref, migration_run_context_locator=run_loc, target_artifact_locator=t, created_at_utc=issued_at_utc, store=store, integrity=integ)[0].to_dict(), root_signer) for k, t in tgts)
    roots = tuple(sorted((*(() if comp_root_loc is None else (comp_root_loc,)), *built, *extra_roots), key=lambda x: canonicalize_jcs(x.to_dict())))
    head_loc = sign_fn(RetentionRootSetHead(f"head:{tag}:e{epoch}", cell_ref, epoch, roots, gen_loc, issued_at_utc).to_dict(), head_signer)
    if emit_proof and built:
        _emit_ret_adm_proof(store, sign_fn, cell_ref, run_loc, gen_loc, head_loc, sort_artifact_locators(built, field_name="admitted"), issued_at_utc, tag, epoch, head_signer, root_signer)
    return head_loc, gen_loc
def s16_pins(keys: Mapping[str, Any], *, stab: bool = True) -> dict[str, Any]:
    """Return full pinned keyword args (`role_key_ids`, `expected_clock_key_id`, nested S13/S14/7B, and identity maps)."""
    role_names = S16_STABILIZATION_ROLE_KEYS if stab else S16_INCIDENT_ROLLBACK_ROLE_KEYS
    return {"role_key_ids": {r: keys[r].key_id for r in role_names}, "expected_clock_key_id": keys["clock"].key_id, **s16_nested_pins(keys), **s16_identity_pins()}


def _pick_reg(smap: Mapping[str, Any], doc: Any, default: ArtifactLocator) -> ArtifactLocator:
    return smap["_picker"](doc, default) if callable(smap.get("_picker")) else smap.get(str(doc.get("$schema", "") if isinstance(doc, Mapping) else getattr(doc, "SCHEMA", "")), default)
def _wrap_store_sign(orig_fn: Any, keys: Mapping[str, Any], smap: Mapping[str, Any] | None = None, default_reg: ArtifactLocator | None = None) -> Any:
    def _inner(st: Any, envelope: Mapping[str, Any], priv_pem: Path, *, registry_locator: Any = None, key_id: str | None = None) -> Any:
        role = _SCHEMA_SIGNER_ROLE.get(str(envelope.get("$schema")))
        reg_l = _pick_reg(smap or {}, envelope, registry_locator if registry_locator is not None else default_reg)
        k = keys[role] if role is not None and role in keys else None
        return orig_fn(st, envelope, k.pem, registry_locator=reg_l, key_id=k.key_id) if k else orig_fn(st, envelope, priv_pem, registry_locator=reg_l, key_id=key_id)
    return _inner
def _s16_role_for(doc: Any, role: str) -> str:
    return "upstream" if type(doc) is SeamParityRecord else _SCHEMA_SIGNER_ROLE.get(str(doc.get("$schema") if isinstance(doc, Mapping) else getattr(doc, "SCHEMA", None)), role)
def _make_multi_key_fixture_verifier(keys: Mapping[str, Any]) -> type[Any]:
    by_kid = {k.key_id: k.raw32 for k in keys.values()}
    class _MultiKeyFixtureVerifier:
        def __init__(self, _raw32: bytes) -> None: pass
        def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any) -> None: gov_p1.verify_envelope(dict(envelope), domain_prefix, by_kid[str(envelope["integrity"]["key_id"])])
    return _MultiKeyFixtureVerifier


def _install_seed_hooks(mp: pytest.MonkeyPatch, env: up.Env, keys: Mapping[str, Any], reg: ArtifactLocator, smap: dict[str, ArtifactLocator]) -> None:
    store, orig_env_sign, orig_env_sdict = env.store, env.sign, env.signed_dict
    orig_cons_fn, orig_drv_fn = seam.build_consumer_artifacts, pr4._store_driver_and_registry

    def _build_consumer(st: Any, sg_: Any, run_loc: ArtifactLocator) -> dict[str, Any]:
        res = orig_cons_fn(st, sg_, run_loc)
        st.put_bytes(res["cond_bytes"])
        ff_loc = orig_env_sign(res["ff_s"], "consumer_routing_verifier")
        ff_s = ConsumerFeatureFlagContract.from_dict(store.get_json_artifact(ff_loc), require_signed=True)
        rb_body = replace(res["rb_s"], feature_flag_contract_locator=ff_loc, feature_flag_contract_digest=ff_loc.content_digest, capture_replay_digest="", integrity=None)
        rb_loc = orig_env_sign(rb_body, "hermes_deployment_surface_verifier")
        return {**res, "ff_s": ff_s, "ff_loc": ff_loc, "rb_s": ConsumerDeploymentReadback.from_dict(store.get_json_artifact(rb_loc), require_signed=True), "rb_loc": rb_loc}

    def _consumer_readback(e: up.Env, captured: str, clock_loc: ArtifactLocator) -> ArtifactLocator:
        return orig_env_sign(replace(e.locs["cons"]["rb_s"], deployment_config_result_locator=e.locs["dep_res"], captured_at_utc=captured, clock_attestation_locator=clock_loc, capture_replay_digest="", integrity=None), "hermes_deployment_surface_verifier")

    def _store_driver_reg(st: Any, sg_: Any, *, signed: bool) -> tuple[ArtifactLocator, ArtifactLocator, ArtifactLocator]:
        reg_loc, driver_loc, clk_loc = orig_drv_fn(st, sg_, signed=signed)
        snap_d = {**_strip(st.get_json_artifact(reg_loc)), "valid_until_utc": "2028-01-01T00:00:00Z"}
        caps = [*snap_d["capabilities"], *([{**snap_d["capabilities"][0], "capability_ref": "cap:campaign-basic-v1"}] if all(c["capability_ref"] != "cap:campaign-basic-v1" for c in snap_d["capabilities"]) else [])]
        if "_promote_7b" in smap:
            caps = [{**c, "state": "fixture_certified"} for c in caps]
        snap_d["capabilities"] = sorted(caps, key=lambda c: canonicalize_jcs([c["capability_ref"], c["resource_scope_ref"]]))
        k = keys["registry_publisher"]
        return pr4.sign_and_store_envelope(st, snap_d, k.pem, registry_locator=_pick_reg(smap, snap_d, reg), key_id=k.key_id)[1], driver_loc, clk_loc

    def _swap_reg_call(fn: Any, doc: Any, role: str) -> Any:
        sch = str(doc.get("$schema") if isinstance(doc, Mapping) else getattr(doc, "SCHEMA", ""))
        orig_reg = env.reg; env.reg = _pick_reg(smap, doc if isinstance(doc, Mapping) else (doc.to_dict() if hasattr(doc, "to_dict") else {"$schema": sch}), orig_reg)
        try: return fn(doc, _s16_role_for(doc, role))
        finally: env.reg = orig_reg
    orig_store_model, orig_s12_dig = pr4.store_model, up.s12._digest
    def _op_store_model(st: Any, sg_: Any, obj: Any, *, signed: bool = False) -> Any:
        return orig_store_model(st, sg_, replace(obj, admitted_at_utc="2026-11-29T01:00:00Z") if type(obj).__name__ == "AdmittedCollection" and getattr(obj, "collection_purpose", None) == "operational_read" else obj, signed=signed)
    for obj, name, val in ((env, "sign", lambda d, r="upstream": _swap_reg_call(orig_env_sign, d, r)), (env, "signed_dict", lambda d, r="upstream": _swap_reg_call(orig_env_sdict, d, r)), (pr5w, "_FixtureP1Verifier", lambda _raw32: _make_multi_key_fixture_verifier(keys)(_raw32)), (pr4, "sign_and_store_envelope", _wrap_store_sign(pr4.sign_and_store_envelope, keys, smap, reg)), (seam, "sign_and_store_envelope", _wrap_store_sign(seam.sign_and_store_envelope, keys, smap, reg)), (pr4, "_store_driver_and_registry", _store_driver_reg), (pr4, "store_model", _op_store_model), (up.s12, "_digest", lambda tag: store.get_json_artifact(env.locs["reg_snap"])["resource_mapping_contract_digest"] if tag == "resource-mapping" and "reg_snap" in env.locs else orig_s12_dig(tag)), (seam, "build_consumer_artifacts", _build_consumer), (up, "consumer_readback", _consumer_readback)):
        mp.setattr(obj, name, val)

def seed_s15_cutover_world(
    root: Path, store: Any, keys: Mapping[str, Any], reg: ArtifactLocator, *, reg_by_schema: Mapping[str, ArtifactLocator] | None = None, promote_live_snap: bool = True,
) -> dict[str, Any]:
    """Seed the real stub-free S11–S15 closure + cutover into `store`, signed by `keys` under `reg` (or per-schema epochs)."""
    env, smap = up.Env(root, store, keys, reg), dict(reg_by_schema or {})
    if promote_live_snap:
        smap["_promote_7b"] = reg
    with pytest.MonkeyPatch.context() as mp:
        _install_seed_hooks(mp, env, keys, reg, smap)
        for fn in (up.seed_run_context, up.seed_build_chain, up.seed_activation, up.seed_pre_cutover, up.seed_driver, up.seed_gate3, up.seed_7b_record, up.seed_live_certification):
            fn(env)
        store.put_bytes(env.locs["seam_bytes"])
        if promote_live_snap:
            s7b = _strip(store.get_json_artifact(env.locs["reg_snap"]))
            s_op = {**s7b, "snapshot_id": "registry-snapshot:ibvi-live-002", "issued_at_utc": "2026-11-29T00:00:30Z", "capabilities": [{**c, "state": "live_certified"} if c["capability_ref"] == "cap:campaign-basic-v1" else c for c in s7b["capabilities"]]}
            k = keys["registry_publisher"]
            env.locs["reg_snap"] = pr4.sign_and_store_envelope(store, s_op, k.pem, registry_locator=_pick_reg(smap, s_op, reg), key_id=k.key_id)[1]
        for fn in (up.seed_operational_prereqs, up.seed_s13, s15w.seed_s14, s15w.seed_manifest_and_validation, s15w.seed_attestation, s15w.seed_gate4, s15w.seed_cutover):
            fn(env)
    return _export_seeded_world(store, env)

def _export_seeded_world(store: Any, env: up.Env) -> dict[str, Any]:
    lc, cons = env.locs, env.locs["cons"]
    cut_core = store.get_json_artifact(lc["cut"])
    cut_rb_loc = ArtifactLocator.from_dict(cut_core["consumer_deployment_readback_locator"])
    cut_rb = ConsumerDeploymentReadback.from_dict(store.get_json_artifact(cut_rb_loc), require_signed=True)
    return {
        "run": lc["run"], "manifest": lc["manifest"], "mvr": lc["record"], "payload": lc["payload"], "att": lc["att"],
        "att_proof": lc["att_proof"], "g4": lc["g4"], "g4_profile": lc["g4_profile"], "cut": lc["cut"], "cut_proof": lc["cut_proof"],
        "cut_core": cut_core, "head": lc["head"], "transition": lc["transition"], "certificate": lc["certificate"],
        "release": lc["release"], "dep_res": lc["dep_res"], "dep_proof": lc["dep"], "ff": cons["ff_loc"], "ff_s": cons["ff_s"],
        "del": cons["del_loc"], "cut_rb_loc": cut_rb_loc, "rb_s": cut_rb, "tri_digest": cut_core["tripartite_cutover_digest"],
        "cut_ts": cut_core["effective_cutover_at_utc"], "cut_ts_us": (s14.T0 + 100_000) * 1000,
        "c_sha": cons["c_sha"], "flag_key": cut_core["flag_key"], "routing_target": cut_core["routing_target"],
        "disabled_legacy_route": cut_rb.live_disabled_legacy_route, "cert_until": up.CERT_UNTIL,
        "g4_until": store.get_json_artifact(lc["g4"])["valid_until_utc"],
        "adp_ref": cons["ff_s"].adapter_git_artifact, "flg_ref": cons["ff_s"].feature_flag_git_artifact,
        "cond_ref": f"cell-object:sha256:{hashlib.sha256(cons['cond_bytes']).hexdigest()}",
        "reg_snap": lc["reg_snap"], "op_prereqs": lc["op_prereqs"], "op_dctx": lc["op_dctx"],
    }


def _strip(doc: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k != "integrity"}


def rewire_cut_effect(
    store: Any, sign_fn: Any, w: Any, *, preds: Any = None, nonce: str | None = None,
    verified_at_utc: str | None = None, target_patch: Mapping[str, Any] | None = None, ts_base_dt: datetime.datetime | None = None,
) -> ArtifactLocator:
    """Re-sign the S15 cutover effect chain on cloned world `w` after mutating upstream locators or cutover fields."""
    old_p, old_a, old_r, old_e, old_c = (_strip(store.get_json_artifact(w.cut_proof if l is None else ArtifactLocator.from_dict(l))) for l in (None, *(store.get_json_artifact(w.cut_proof)[k] for k in ("authorization_locator", "reservation_locator", "execution_locator", "consumption_locator"))))
    g4_doc, man_dig = store.get_json_artifact(w.g4_loc), p1_content_digest(store.get_json_artifact(w.man_loc))
    shared_keys = ("migration_run_context_locator", "gate4_verification_record_locator", "gate4_verification_record_digest", "tripartite_cutover_digest", "tenant_ref", "binding_ref", "consumer_repository", "consumer_commit_sha", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "consumer_deployment_readback_locator", "consumer_deployment_readback_digest", "flag_key", "routing_target", "live_certification_head_locator", "live_certification_head_epoch", "live_certification_head_digest", "certified_fingerprint_digest")
    subj = {
        **old_a["subject"], **{k: w.cut_core[k] for k in shared_keys},
        "manifest_locator": w.man_loc.to_dict(), "manifest_digest": man_dig,
        "manifest_validation_record_locator": w.mvr_loc.to_dict(), "manifest_validation_record_digest": w.mvr_loc.content_digest,
        "readiness_attestation_locator": w.att_loc.to_dict(), "readiness_attestation_digest": w.att_loc.content_digest,
        "readiness_attestation_effect_proof_locator": w.rep_loc.to_dict(), "readiness_attestation_effect_proof_digest": w.rep_loc.content_digest,
        "gate4_valid_until_utc": g4_doc["valid_until_utc"], "live_certification_certificate_locator": w.cert_loc.to_dict(),
        "legacy_seam_release_locator": w.seam_loc.to_dict(), "legacy_seam_release_digest": w.seam_loc.content_digest, **(dict(target_patch) if target_patch else {}),
    }
    pred_locs = sort_artifact_locators((w.man_loc, w.mvr_loc, w.att_loc, w.rep_loc, w.g4_loc, w.seam_loc), field_name="p") if preds is None else preds
    n = old_a["single_use_nonce"] if nonce is None else nonce
    iso = lambda s: (ts_base_dt + datetime.timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_a, t_r, t_e, t_c, t_p = (iso(-5), iso(-4), iso(1), iso(2), iso(3)) if ts_base_dt else (old_a["issued_at_utc"], old_r["reserved_at_utc"], old_e["executed_at_utc"], old_c["consumed_at_utc"], verified_at_utc or old_p["verified_at_utc"])
    auth = sign_fn({**old_a, "subject": subj, "single_use_nonce": n, "issued_at_utc": t_a, "predecessor_locators": [p.to_dict() for p in pred_locs]}, "cutover_authorizer")
    resv = sign_fn({**old_r, "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "subject": subj, "single_use_nonce": n, "reserved_at_utc": t_r}, "reservation_service")
    exe = sign_fn({**old_e, "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "subject": subj, "single_use_nonce": n, "action_result_locator": w.cut_loc.to_dict(), "executed_at_utc": t_e}, "cutover_executor")
    cons = sign_fn({**old_c, "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "single_use_nonce": n, "consumed_at_utc": t_c}, "consumption_ledger")
    return sign_fn({**old_p, "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(), "action_result_locator": w.cut_loc.to_dict(), "verified_at_utc": t_p}, "readiness_builder")
def rewire_dep_slot(store: Any, sign_fn: Any, w: Any, dep_res_patch: Mapping[str, Any]) -> tuple[ArtifactLocator, ArtifactLocator]:
    """Mutate slot-8 `DeploymentConfigExecutionResult`, re-sign its effect chain, and update `w.man_loc`."""
    old_p, old_e, old_c, old_res = (_strip(store.get_json_artifact(w.dep_proof if l is None else ArtifactLocator.from_dict(l))) for l in (None, *(store.get_json_artifact(w.dep_proof)[k] for k in ("execution_locator", "consumption_locator", "action_result_locator"))))
    dep_res_loc = sign_fn({**old_res, **dep_res_patch}, "deployment_verifier")
    dep_exe = sign_fn({**old_e, "action_result_locator": dep_res_loc.to_dict()}, "deployment_verifier")
    dep_cons = sign_fn({**old_c, "execution_locator": dep_exe.to_dict()}, "consumption_ledger")
    w.dep_proof = sign_fn({**old_p, "execution_locator": dep_exe.to_dict(), "consumption_locator": dep_cons.to_dict(), "action_result_locator": dep_res_loc.to_dict()}, "readiness_builder")
    man = _strip(store.get_json_artifact(w.man_loc))
    man["prerequisite_locators"] = [{"slot": s["slot"], "locator": w.dep_proof.to_dict()} if s["slot"] == "deployment_config_effect_proof" else s for s in man["prerequisite_locators"]]
    w.man_loc, w.dep_loc = sign_fn(man, "readiness_builder"), dep_res_loc
    return dep_res_loc, w.man_loc
def _rewire_att_chain(store: Any, sign_fn: Any, w: Any, man_dig: str, mvr_doc: Mapping[str, Any]) -> None:
    old_p, old_a, old_r, old_e, old_c, old_att = (_strip(store.get_json_artifact(x)) for x in (w.rep_loc, *(ArtifactLocator.from_dict(store.get_json_artifact(w.rep_loc)[k]) for k in ("authorization_locator", "reservation_locator", "execution_locator", "consumption_locator")), w.att_loc))
    dkeys = ("resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest")
    subj = {**old_a["subject"], "manifest_locator": w.man_loc.to_dict(), "manifest_digest": man_dig, "manifest_validation_record_locator": w.mvr_loc.to_dict(), "manifest_validation_record_digest": w.mvr_loc.content_digest, "readiness_attestation_payload_locator": w.pay_loc.to_dict(), "readiness_attestation_payload_digest": w.pay_loc.content_digest, **{k: mvr_doc[k] for k in dkeys}}
    preds = [p.to_dict() for p in sort_artifact_locators((w.pay_loc, w.man_loc, w.mvr_loc), field_name="ap")]
    auth = sign_fn({**old_a, "subject": subj, "predecessor_locators": preds}, "readiness_authorizer")
    resv = sign_fn({**old_r, "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "subject": subj}, "reservation_service")
    w.att_loc = sign_fn({**old_att, "payload_locator": w.pay_loc.to_dict(), "payload_digest": w.pay_loc.content_digest, "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict()}, "readiness_attestor")
    exe = sign_fn({**old_e, "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "subject": subj, "action_result_locator": w.att_loc.to_dict()}, "readiness_attestation_executor")
    cons = sign_fn({**old_c, "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict()}, "consumption_ledger")
    w.rep_loc = sign_fn({**old_p, "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(), "action_result_locator": w.att_loc.to_dict()}, "readiness_builder")
def _rewire_g4_and_cut(
    store: Any, sign_fn: Any, w: Any, man_dig: str, mvr_doc: Mapping[str, Any], g4_patch: Mapping[str, Any] | None,
) -> None:
    dkeys = ("resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest")
    inputs = sort_artifact_locators((w.run_loc, w.man_loc, w.mvr_loc, w.pay_loc, w.att_loc, w.rep_loc, w.head_loc, w.cert_loc, w.seam_loc, w.prof_loc), field_name="in")
    g4_doc = {
        **_strip(store.get_json_artifact(w.g4_loc)), "manifest_locator": w.man_loc.to_dict(), "manifest_digest": man_dig, "manifest_validation_record_locator": w.mvr_loc.to_dict(), "manifest_validation_record_digest": w.mvr_loc.content_digest,
        "readiness_attestation_payload_locator": w.pay_loc.to_dict(), "readiness_attestation_locator": w.att_loc.to_dict(), "readiness_attestation_effect_proof_locator": w.rep_loc.to_dict(), "live_certification_head_locator": w.head_loc.to_dict(),
        "live_certification_head_digest": w.head_loc.content_digest, "live_certification_certificate_locator": w.cert_loc.to_dict(), "gate4_freshness_profile_locator": w.prof_loc.to_dict(), "gate4_freshness_profile_digest": w.prof_loc.content_digest,
        "legacy_seam_release_locator": w.seam_loc.to_dict(), "resolved_input_locator_set": [x.to_dict() for x in inputs], **{k: mvr_doc[k] for k in dkeys}, **(dict(g4_patch) if g4_patch else {}),
    }
    w.g4_loc = sign_fn(g4_doc, "gate4_verifier")
    w.cut_core.update(gate4_verification_record_locator=w.g4_loc.to_dict(), gate4_verification_record_digest=w.g4_loc.content_digest, live_certification_head_locator=w.head_loc.to_dict(), live_certification_head_digest=w.head_loc.content_digest)
    w.cut_loc = sign_fn(w.cut_core, "cutover_executor")
    w.cut_proof = rewire_cut_effect(store, sign_fn, w)
def rewire_from_manifest(
    store: Any, sign_fn: Any, ctx: Any, w: Any, *, recompute_mvr: bool = True,
    mvr_patch: Mapping[str, Any] | None = None, g4_patch: Mapping[str, Any] | None = None,
) -> None:
    """Re-sign `mvr -> pay -> att -> rep -> g4 -> cut -> cut_proof` on cloned world `w`."""
    man = MigrationManifest.from_dict(store.get_json_artifact(w.man_loc), require_signed=True)
    man_dig = p1_content_digest(man.to_dict())
    mvr_doc = {**_strip(store.get_json_artifact(w.mvr_loc)), "manifest_locator": w.man_loc.to_dict(), "manifest_digest": man_dig, "observed_live_certification_head_locator": w.head_loc.to_dict(), "observed_live_certification_head_digest": w.head_loc.content_digest}
    if recompute_mvr:
        ps = OperationalReadProofSet.from_dict(store.get_json_artifact(man.slot_locator("operational_read_proof_set")), require_signed=True)
        drv = compute_manifest_derived_digests(ctx, man, w.man_loc, operational_read_effect_proof_locators=ps.operational_read_effect_proof_locators)
        mvr_doc.update(resolved_locator_set=[x.to_dict() for x in drv.resolved_locator_set], resolved_graph_digest=drv.resolved_graph_digest, tripartite_equality_digest=drv.tripartite_equality_digest, effect_proof_set_digest=drv.effect_proof_set_digest, rollback_receipt_digest=drv.rollback_receipt_digest)
    if mvr_patch: mvr_doc.update(mvr_patch)
    w.mvr_loc = sign_fn(mvr_doc, "readiness_validator")
    dkeys = ("resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest")
    w.pay_loc = sign_fn({**_strip(store.get_json_artifact(w.pay_loc)), "manifest_locator": w.man_loc.to_dict(), "manifest_digest": man_dig, "manifest_validation_record_locator": w.mvr_loc.to_dict(), "manifest_validation_record_digest": w.mvr_loc.content_digest, **{k: mvr_doc[k] for k in dkeys}}, "readiness_validator")
    _rewire_att_chain(store, sign_fn, w, man_dig, mvr_doc); _rewire_g4_and_cut(store, sign_fn, w, man_dig, mvr_doc, g4_patch)


def make_inc_events_stub(
    sign_fn: Any, run_loc: ArtifactLocator, fk: str, rt: str, *, tog_iso: str, ack_iso: str, drn_iso: str,
    tag: str, unc_ms: int = 0, tog_ms: int, ack_ms: int, drn_ms: int, auth_loc: ArtifactLocator,
    clk_offset_ms: int = 0, rbk_iso: str | None = None, rbk_ms: int | None = None,
) -> dict[str, ArtifactLocator]:
    """Store signed incident-rollback toggle/ack/drain/readback events and their bound clocks."""
    common = {"migration_run_context_locator": run_loc.to_dict(), "rollback_mode": "incident_rollback"}
    c, r_iso, r_ms = {}, rbk_iso or drn_iso, drn_ms if rbk_ms is None else rbk_ms
    for k, iso in (("tog", tog_iso), ("ack", ack_iso), ("drn", drn_iso), ("rbk", r_iso)):
        dt = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00")) + datetime.timedelta(milliseconds=clk_offset_ms)
        iss, exp = (dt - datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"), (dt + datetime.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c[k] = sign_fn(ClockAttestation(f"clock:{tag}-{k}", dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), unc_ms, iss, exp, 600).to_dict(), "clock")
    tog = sign_fn({"$schema": RollbackToggleEvent.SCHEMA, **common, "authorization_locator": auth_loc.to_dict(), "flag_key": fk, "target_flag_enabled": False, "routing_target": rt, "boundary_query_ids": ["b-000"], "toggled_at_utc": tog_iso, "toggle_epoch_ms": tog_ms, "clock_attestation_locator": c["tog"].to_dict()}, "toggle_executor")
    ack = sign_fn({"$schema": FeatureFlagAckRecord.SCHEMA, **common, "toggle_event_locator": tog.to_dict(), "flag_key": fk, "observed_flag_enabled": False, "routing_target": rt, "observed_boundary_query_ids": ["b-000"], "acked_at_utc": ack_iso, "ack_epoch_ms": ack_ms, "clock_attestation_locator": c["ack"].to_dict()}, "hermes_runtime")
    drn = sign_fn({"$schema": RollbackDrainRecord.SCHEMA, **common, "toggle_event_locator": tog.to_dict(), "drained_query_ids": ["b-000"], "all_inflight_drained": True, "drained_at_utc": drn_iso, "drain_epoch_ms": drn_ms, "clock_attestation_locator": c["drn"].to_dict()}, "routing_runtime")
    rbk = sign_fn({"$schema": FeatureFlagReadbackRecord.SCHEMA, **common, "drain_record_locator": drn.to_dict(), "flag_key": fk, "observed_flag_enabled": False, "routing_target": rt, "post_drain_confirmed": True, "readback_at_utc": r_iso, "readback_epoch_ms": r_ms, "clock_attestation_locator": c["rbk"].to_dict()}, "hermes_runtime")
    return {"tog": tog, "ack": ack, "drn": drn, "rbk": rbk}

def put_inc_auth_stub(
    store: Any, sign_fn: Any, run_loc: ArtifactLocator, cut_proof_loc: ArtifactLocator, subj_cut_loc: ArtifactLocator,
    disq_loc: ArtifactLocator, *, tag: str, pre_iso: str, issued_utc: str, valid_until_utc: str, auth_role: str = "incident_rollback_authorizer",
) -> tuple[ArtifactLocator, ArtifactLocator, dict[str, Any]]:
    """Store signed `RollbackPrestateRecord` and typed `incident_rollback` `AuthorizationReceipt`."""
    cut = store.get_json_artifact(subj_cut_loc)
    pdt = datetime.datetime.fromisoformat(pre_iso.replace("Z", "+00:00"))
    iss, exp = (pdt - datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"), (pdt + datetime.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    p_clk = sign_fn(ClockAttestation(f"clock:pre-{tag}", pre_iso, 0, iss, exp, 600).to_dict(), "clock")
    prb_clk = sign_fn(ClockAttestation(f"clock:prb-{tag}", pre_iso, 0, iss, exp, 600).to_dict(), "clock")
    pre_loc = sign_fn({"$schema": RollbackPrestateRecord.SCHEMA, "migration_run_context_locator": run_loc.to_dict(), "rollback_mode": "incident_rollback", "consumer_repository": cut["consumer_repository"], "consumer_commit_sha": cut["consumer_commit_sha"], "consumer_deployment_readback_locator": cut["consumer_deployment_readback_locator"], "consumer_deployment_readback_digest": cut["consumer_deployment_readback_digest"], "consumer_feature_flag_contract_locator": cut["consumer_feature_flag_contract_locator"], "ibvi_ads_delegation_contract_locator": cut["ibvi_ads_delegation_contract_locator"], "routing_target": cut["routing_target"], "flag_readback_probe": {"flag_key": cut["flag_key"], "observed_enabled": True, "routing_target": cut["routing_target"], "probed_at_utc": pre_iso, "probe_clock_attestation_locator": prb_clk.to_dict()}, "fallback_health_probe": {"probe_target": "legacy_fallback", "healthy": True, "http_status": 200, "probe_latency_ms": 5, "probed_at_utc": pre_iso, "probe_clock_attestation_locator": prb_clk.to_dict()}, "recorded_at_utc": pre_iso, "clock_attestation_locator": p_clk.to_dict()}, "rollback_verifier")
    disqs = sort_artifact_locators((disq_loc,), field_name="disq")
    subj = IncidentRollbackTarget("incident_rollback_target", run_loc, cut_proof_loc, subj_cut_loc, subj_cut_loc.content_digest, cut["tripartite_cutover_digest"], cut["effective_cutover_at_utc"], disqs, pre_loc, cut["consumer_repository"], cut["consumer_commit_sha"], ArtifactLocator.from_dict(cut["consumer_deployment_readback_locator"]), cut["consumer_deployment_readback_digest"], ArtifactLocator.from_dict(cut["consumer_feature_flag_contract_locator"]), ArtifactLocator.from_dict(cut["ibvi_ads_delegation_contract_locator"]), cut["flag_key"], cut["routing_target"], True).to_dict()
    preds = [p.to_dict() for p in sort_artifact_locators((cut_proof_loc, subj_cut_loc, pre_loc, *disqs), field_name="p")]
    auth_loc = sign_fn({"$schema": AuthorizationReceipt.SCHEMA, "migration_run_context_locator": run_loc.to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof", "authorization_id": f"auth:{tag}", "subject": subj, "parameters_digest": "sha256:" + "c" * 64, "predecessor_locators": preds, "approving_principal_ref": "principal:inc-01", "single_use_nonce": f"nonce-{tag}", "issued_at_utc": issued_utc, "valid_until_utc": valid_until_utc}, auth_role)
    return auth_loc, pre_loc, subj

def cutover_driver_cap_scope(store: Any, cut_core: Mapping[str, Any]) -> tuple[str, str, str, str]:
    """Resolve `(driver_id, driver_contract_digest, capability_ref, resource_scope_ref)` from a seeded cutover."""
    head = store.get_json_artifact(ArtifactLocator.from_dict(cut_core["live_certification_head_locator"]))
    cand = store.get_json_artifact(ArtifactLocator.from_dict(store.get_json_artifact(ArtifactLocator.from_dict(head["transition_locator"]))["certification_7b_locator"]))["candidate_execution"]
    adm = store.get_json_artifact(ArtifactLocator.from_dict(cand["admitted_collection_locator"]))
    return cand["driver_id"], cand["driver_contract_digest"], adm["requested_capabilities"][0], adm["resource_scope_ref"]


def mutate_feature_flag_bytes(store: Any, sign_fn: Any, w: Any) -> None:
    """Flip live feature-flag bytes to `default_enabled=True` while keeping contract/readback metadata self-consistent."""
    flg_bytes = canonicalize_jcs({"flag_key": w.flag_key, "default_enabled": True, "disabled_legacy_route": w.disabled_legacy_route, "enabled_smart_ads_route": w.routing_target}); store.put_bytes(flg_bytes)
    flg_sha = "sha256:" + hashlib.sha256(flg_bytes).hexdigest()
    prov_loc = sign_fn({**_strip(store.get_json_artifact(w.ff_s.feature_flag_git_artifact.git_provenance_locator)), "file_content_sha256": flg_sha, "git_blob_oid": compute_git_blob_oid(flg_bytes)}, "upstream")
    flg_art = replace(w.ff_s.feature_flag_git_artifact, git_blob_oid=compute_git_blob_oid(flg_bytes), file_content_sha256=flg_sha, git_provenance_locator=prov_loc)
    w.ff_loc = sign_fn({**_strip(store.get_json_artifact(w.ff_loc)), "feature_flag_git_artifact": flg_art.to_dict()}, "consumer_routing_verifier")
    w.ff_s = ConsumerFeatureFlagContract.from_dict(store.get_json_artifact(w.ff_loc), require_signed=True)
    w.rb_loc = sign_fn(replace(w.rb_s, feature_flag_contract_locator=w.ff_loc, feature_flag_contract_digest=w.ff_loc.content_digest, live_feature_flag_artifact=flg_art, live_feature_flag_object_ref=f"cell-object:{flg_sha}", capture_replay_digest="", integrity=None).to_dict(), "hermes_deployment_surface_verifier")
    man, tt = _strip(store.get_json_artifact(w.man_loc)), MigrationManifest.from_dict(store.get_json_artifact(w.man_loc), require_signed=True).tripartite_target
    cs = tt.consumer_side
    cons_dig = compute_consumer_contract_digest(adapter_git_artifact=cs.adapter_git_artifact, feature_flag_git_artifact=flg_art, resolved_feature_flag_contract_envelope=store.get_json_artifact(w.ff_loc), resolved_delegation_contract_envelope=store.get_json_artifact(w.dg_loc))
    new_tt = TripartiteTarget(tt.legacy_side, tt.canonical_side, replace(cs, feature_flag_git_artifact=flg_art, feature_flag_contract_locator=w.ff_loc, consumer_contract_digest=cons_dig), "")
    man["tripartite_target"] = new_tt.to_dict(); w.man_loc = sign_fn(man, "readiness_builder")
    w.cut_core.update(tripartite_cutover_digest=new_tt.tripartite_digest, consumer_feature_flag_contract_locator=w.ff_loc.to_dict(), consumer_deployment_readback_locator=w.rb_loc.to_dict(), consumer_deployment_readback_digest=w.rb_loc.content_digest)
    w.cut_loc = sign_fn(w.cut_core, "cutover_executor")


def _build_op_renewal(store: Any, sign_fn: Any, cert_sel_loc: ArtifactLocator, adm_dt: datetime.datetime, *, valid_until_override: str | None = None) -> ArtifactLocator:
    cert_sel = _strip(store.get_json_artifact(cert_sel_loc))
    pkt = _strip(store.get_json_artifact(ArtifactLocator.from_dict(cert_sel["evidence_packet_locator"])))
    reval_dt = (datetime.datetime.fromisoformat(valid_until_override.replace("Z", "+00:00")) - datetime.timedelta(seconds=int(cert_sel["maximum_age_seconds"]))) if valid_until_override else (adm_dt - datetime.timedelta(seconds=30))
    reval = reval_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    r_unt = valid_until_override or (reval_dt + datetime.timedelta(seconds=int(cert_sel["maximum_age_seconds"]))).strftime("%Y-%m-%dT%H:%M:%SZ")
    pkt_loc = sign_fn({**pkt, "revalidated_at_utc": reval, "valid_until_utc": r_unt}, "upstream")
    return sign_fn({**cert_sel, "selection_role": "operational_renewal", "certification_selection_locator": cert_sel_loc.to_dict(), "evidence_packet_locator": pkt_loc.to_dict(), "revalidated_at_utc": reval, "valid_until_utc": r_unt}, "upstream")

def make_failing_collection_result(
    store: Any, sign_fn: Any, cut_core: Mapping[str, Any], *, retrieved_at_utc: str,
    call_side: str = "operational", collection_purpose: str = "operational_read",
    driver_id: str | None = None, registry_snapshot_locator: ArtifactLocator | None = None,
    gate3_renewal_override: ArtifactLocator | None = None, head_override: ArtifactLocator | None = None,
    trans_override: ArtifactLocator | None = None, cert_override: ArtifactLocator | None = None,
    cap_dig_override: str | None = None, renewal_until_override: str | None = None,
) -> ArtifactLocator:
    """Store a signed failing `collection_result/v1` bound to a post-cutover operational renewal execution."""
    head_loc = head_override or ArtifactLocator.from_dict(cut_core["live_certification_head_locator"])
    trn_loc = ArtifactLocator.from_dict(store.get_json_artifact(ArtifactLocator.from_dict(cut_core["live_certification_head_locator"]))["transition_locator"])
    trn = store.get_json_artifact(trn_loc)
    ep = store.get_json_artifact(ArtifactLocator.from_dict(store.get_json_artifact(ArtifactLocator.from_dict(trn["certification_7b_locator"]))["candidate_execution"]["effect_proof_locator"]))
    orig = CollectionResult.from_dict(store.get_json_artifact(ArtifactLocator.from_dict(ep["action_result_locator"])), require_signed=False)
    orig_adm = AdmittedCollection.from_dict(store.get_json_artifact(orig.admitted_collection_locator), require_signed=False)
    adm_dt = datetime.datetime.fromisoformat(retrieved_at_utc.replace("Z", "+00:00")) - datetime.timedelta(seconds=2)
    iss, exp = (adm_dt - datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"), (adm_dt + datetime.timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    adm_clk = sign_fn(ClockAttestation("clock:adm-disq", adm_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), 10, iss, exp, 600).to_dict(), "clock")
    prereqs = orig_adm.purpose_prerequisite_locators
    if collection_purpose == "operational_read":
        man_slot = lambda s: ArtifactLocator.from_dict(next(x["locator"] for x in store.get_json_artifact(ArtifactLocator.from_dict(store.get_json_artifact(ArtifactLocator.from_dict(cut_core["gate4_verification_record_locator"]))["manifest_locator"]))["prerequisite_locators"] if x["slot"] == s))
        ren = gate3_renewal_override or _build_op_renewal(store, sign_fn, ArtifactLocator.from_dict(trn["gate3_selection_locator"]), adm_dt, valid_until_override=renewal_until_override)
        dctx = ArtifactLocator.from_dict(store.get_json_artifact(ArtifactLocator.from_dict(store.get_json_artifact(man_slot("shadow_acceptance"))["shadow_mode_activation_result_locator"]))["ibvi_ads_delegation_context_locator"])
        prereqs = PurposePrerequisiteLocators(purpose="operational_read", legacy_step2_evidence_locator=orig_adm.purpose_prerequisite_locators.legacy_step2_evidence_locator, live_read_activation_receipt_locator=man_slot("legacy_live_read_activation"), live_certification_head_locator=head_loc, live_certification_transition_locator=trans_override or trn_loc, live_certification_certificate_locator=cert_override or man_slot("live_certification_certificate"), gate3_operational_renewal_locator=ren, workload_identity_effect_proof_locator=man_slot("workload_identity_effect_proof"), deployment_effect_proof_locator=man_slot("deployment_config_effect_proof"), delegation_context_locator=dctx)
    elif collection_purpose == "fixture_7a":
        prereqs = PurposePrerequisiteLocators(purpose="fixture_7a", sealed_sandbox_profile_locator=ArtifactLocator.from_digest("smart_ads/sealed_sandbox_profile/v1", "sha256:" + "1" * 64), regression_fixture_locator=ArtifactLocator.from_digest("smart_ads/regression_fixture/v1", "sha256:" + "2" * 64))
    reg_loc = registry_snapshot_locator or orig_adm.registry_snapshot_locator
    rsnap = PrivateRegistrySnapshot.from_dict(store.get_json_artifact(reg_loc), require_signed=False)
    cap_dig = cap_dig_override or jcs_sha256([rsnap.get_capability(c, orig_adm.resource_scope_ref).to_dict() for c in orig_adm.requested_capabilities])
    new_adm = replace(orig_adm, collection_purpose=collection_purpose, admitted_at_utc=adm_dt.strftime("%Y-%m-%dT%H:%M:%SZ"), clock_attestation_locator=adm_clk, registry_snapshot_locator=reg_loc, registry_snapshot_digest=reg_loc.content_digest, driver_id=driver_id or orig_adm.driver_id, driver_capability_snapshot_digest=cap_dig, purpose_prerequisite_locators=prereqs, required_effect_roles=PURPOSE_REQUIRED_EFFECT_ROLES[collection_purpose], integrity=None)  # type: ignore[arg-type]
    new_adm_loc = sign_fn(new_adm.to_dict(), "upstream")
    failed = replace(orig, admitted_collection_locator=new_adm_loc, admitted_collection_digest=new_adm_loc.content_digest, call_side=call_side, registry_snapshot_locator=reg_loc, registry_snapshot_digest=reg_loc.content_digest, retrieval_context=replace(orig.retrieval_context, retrieved_at_utc=retrieved_at_utc), transport_outcome=TransportOutcome(False, 503, False, False, False, False, False, False, False, False, False), candidates=(), normalized_fact_set=None, normalized_fact_set_digest=None, integrity=None)  # type: ignore[arg-type]
    return sign_fn(failed.to_dict(), "upstream")

def clone_alt_cutover_stub(store: Any, sign_fn: Any, w: Any, *, cut_ts: str) -> tuple[ArtifactLocator, ArtifactLocator]:
    """Create a distinct signed `(CutoverExecutionResult, EffectProof)` in the same run for earlier-cutover tests."""
    cdt = datetime.datetime.fromisoformat(cut_ts.replace("Z", "+00:00"))
    iso_s, iso_us = lambda s: (cdt + datetime.timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ"), lambda s: (cdt + datetime.timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    rclk = sign_fn(ClockAttestation("clock:alt-res", iso_us(-4), 250, iso_s(-20), iso_s(30), 600).to_dict(), "clock")
    pclk = sign_fn(ClockAttestation("clock:alt-pre", iso_us(0), 250, iso_s(-10), iso_s(30), 600).to_dict(), "clock")
    arb_clk = sign_fn(ClockAttestation("clock:alt-rb", iso_us(-5), 250, iso_s(-20), iso_s(30), 600).to_dict(), "clock")
    arb = sign_fn(replace(ConsumerDeploymentReadback.from_dict(store.get_json_artifact(w.rb_loc), require_signed=True), captured_at_utc=iso_us(-5), clock_attestation_locator=arb_clk, capture_replay_digest="", integrity=None).to_dict(), "hermes_deployment_surface_verifier")
    acut_doc = {**_strip(w.cut_core), "cutover_result_id": "cutover:earlier-01", "consumer_deployment_readback_locator": arb.to_dict(), "consumer_deployment_readback_digest": arb.content_digest, "reservation_clock_attestation_locator": rclk.to_dict(), "pre_io_clock_attestation_locator": pclk.to_dict(), "effective_cutover_at_utc": cut_ts}
    acut = sign_fn(acut_doc, "cutover_executor")
    w_alt = type("W", (), {**vars(w), "store": store, "cut_loc": acut, "cut_core": acut_doc, "rb_loc": arb})()
    return acut, rewire_cut_effect(store, sign_fn, w_alt, nonce="nonce:alt-cut-01", target_patch=None, ts_base_dt=cdt)


def mutate_consumer_adapter(store: Any, sign_fn: Any, w: Any) -> None:
    """Mutate `manifest.tripartite_target.consumer_side.adapter_git_artifact` while keeping digests consistent."""
    man = _strip(store.get_json_artifact(w.man_loc))
    tt = MigrationManifest.from_dict(store.get_json_artifact(w.man_loc), require_signed=True).tripartite_target
    new_cs = replace(tt.consumer_side, adapter_git_artifact=replace(tt.consumer_side.adapter_git_artifact, source_path="other/adapter.py"))
    new_tt = TripartiteTarget(tt.legacy_side, tt.canonical_side, new_cs, "")
    man["tripartite_target"] = new_tt.to_dict()
    w.man_loc = sign_fn(man, "readiness_builder")
    w.cut_core["tripartite_cutover_digest"] = new_tt.tripartite_digest


def _rewire_7b_recert(store: Any, sign_fn: Any, t1: Mapping[str, Any], c7_d: Mapping[str, Any], g3_2: ArtifactLocator, new_fp: Mapping[str, Any], *, fresh_7b: bool) -> tuple[ArtifactLocator, dict[str, ArtifactLocator]]:
    efs = {s: store.get_json_artifact(ArtifactLocator.from_dict(t1[f"{s}_effect_proof_locator"])) for s in ("candidate", "reference")}
    adm_o = store.get_json_artifact(ArtifactLocator.from_dict(c7_d["candidate_execution"]["admitted_collection_locator"]))
    adm_l = sign_fn({**_strip(adm_o), "purpose_prerequisite_locators": {**adm_o["purpose_prerequisite_locators"], "gate3_selection_receipt_locator": g3_2.to_dict()}}, "upstream").to_dict() if fresh_7b else c7_d["candidate_execution"]["admitted_collection_locator"]
    res_l = {s: (sign_fn({**_strip(store.get_json_artifact(ArtifactLocator.from_dict(efs[s]["action_result_locator"]))), "admitted_collection_locator": adm_l, "admitted_collection_digest": adm_l["content_digest"]}, "upstream").to_dict() if fresh_7b else efs[s]["action_result_locator"]) for s in efs}
    profs = {r: (sign_fn({**tp, "authorization_binding": {**tp["authorization_binding"], "gate3_selection_locator": g3_2.to_dict()}}, "upstream").to_dict() if tp["authorization_binding"] is not None else it["tolerance_profile_locator"]) for it in c7_d["fact_reconciliations"] if fresh_7b and (r := it["tolerance_profile_locator"]["object_ref"]) and (tp := _strip(store.get_json_artifact(ArtifactLocator.from_dict(it["tolerance_profile_locator"]))))}
    recons = [{**it, "tolerance_profile_locator": profs[it["tolerance_profile_locator"]["object_ref"]], **{s: {**it[s], "fact_evidence_selector": {**it[s]["fact_evidence_selector"], "collection_result_locator": res_l[s]}} for s in efs}} for it in c7_d["fact_reconciliations"]] if fresh_7b else c7_d["fact_reconciliations"]
    eps: dict[str, ArtifactLocator] = {}
    for s, ef_d in efs.items():
        au_o = store.get_json_artifact(ArtifactLocator.from_dict(ef_d["authorization_locator"]))
        sb = {**au_o["subject"], "admitted_collection_locator": adm_l} if fresh_7b else au_o["subject"]
        au = sign_fn({**_strip(au_o), "predecessor_locators": [g3_2.to_dict()], "subject": sb}, "readiness_authorizer")
        rs = sign_fn({**_strip(store.get_json_artifact(ArtifactLocator.from_dict(ef_d["reservation_locator"]))), "authorization_locator": au.to_dict(), "authorization_receipt_digest": au.content_digest, "subject": sb}, "reservation_service")
        ex = sign_fn({**_strip(store.get_json_artifact(ArtifactLocator.from_dict(ef_d["execution_locator"]))), "authorization_locator": au.to_dict(), "reservation_locator": rs.to_dict(), "subject": sb, "action_result_locator": res_l[s]}, f"{s}_execution")
        cn = sign_fn({**_strip(store.get_json_artifact(ArtifactLocator.from_dict(ef_d["consumption_locator"]))), "authorization_locator": au.to_dict(), "authorization_receipt_digest": au.content_digest, "reservation_locator": rs.to_dict(), "execution_locator": ex.to_dict()}, "consumption_ledger")
        eps[s] = sign_fn({**_strip(ef_d), "authorization_locator": au.to_dict(), "reservation_locator": rs.to_dict(), "execution_locator": ex.to_dict(), "consumption_locator": cn.to_dict(), "action_result_locator": res_l[s]}, "readiness_builder")
    return sign_fn({**_strip(c7_d), "gate3_selection_locator": g3_2.to_dict(), "fact_reconciliations": recons, "logical_fact_reconciliation_digest": domain_jcs_sha256(ADR_DATA_DOMAIN_PREFIXES["7b_fact_reconciliations"], recons), **{f"{s}_execution": {**c7_d[f"{s}_execution"], "admitted_collection_locator": adm_l, "effect_proof_locator": eps[s].to_dict(), "gate3_certification_fingerprint": new_fp} for s in efs}}, "certification_7b_record"), eps


def make_changed_fp_recert_head(
    store: Any, sign_fn: Any, oh: ArtifactLocator, *, ts_rec: str, valid_until_utc: str, rmap_dig: str = "sha256:" + "d" * 64, fresh_7b: bool = True,
) -> tuple[ArtifactLocator, ArtifactLocator, ArtifactLocator]:
    """Sign a changed-fingerprint recertification `(head2, cert2, trn2)` descending from `oh`."""
    from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract
    h1 = store.get_json_artifact(oh)
    t1, c1 = store.get_json_artifact(ArtifactLocator.from_dict(h1["transition_locator"])), store.get_json_artifact(ArtifactLocator.from_dict(h1["certificate_locator"]))
    g3_d, c7_d = store.get_json_artifact(ArtifactLocator.from_dict(t1["gate3_selection_locator"])), store.get_json_artifact(ArtifactLocator.from_dict(t1["certification_7b_locator"]))
    new_fp = {**g3_d["certification_fingerprint"], "resource_mapping_contract_digest": rmap_dig}
    fp2, g3_2 = Gate3CertificationFingerprintContract.from_dict(new_fp).digest(), sign_fn({**_strip(g3_d), "certification_fingerprint": new_fp}, "upstream")
    c7_2, eps = _rewire_7b_recert(store, sign_fn, t1, c7_d, g3_2, new_fp, fresh_7b=fresh_7b)
    t2 = sign_fn({**_strip(t1), "transition_kind": "recertification", "previous_head_locator": oh.to_dict(), "certified_fingerprint_digest": fp2, "certification_7b_locator": c7_2.to_dict(), "gate3_selection_locator": g3_2.to_dict(), "candidate_effect_proof_locator": eps["candidate"].to_dict(), "reference_effect_proof_locator": eps["reference"].to_dict(), "finalized_at_utc": ts_rec}, "certification_transition_authority")
    c2 = sign_fn({**_strip(c1), "certified_fingerprint_digest": fp2, "transition_locator": t2.to_dict(), "issued_at_utc": ts_rec, "valid_until_utc": valid_until_utc}, "certification_transition_authority")
    return sign_fn({**_strip(h1), "head_epoch": h1["head_epoch"] + 1, "certified_fingerprint_digest": fp2, "previous_head_locator": oh.to_dict(), "transition_locator": t2.to_dict(), "certificate_locator": c2.to_dict(), "published_at_utc": ts_rec}, "certification_head_service"), c2, t2
