"""Embedded Subprojeto 16 post-cutover stabilization & incident-rollback worker handlers for `--wheel`.

Binds the 4 S16 verifiers (stabilization hour bucket, stabilization period completion, incident rollback result and
incident rollback receipt) inside the isolated wheel subprocess with full multi-key registry pinning and timestamp
bounds across nested heartbeats, routing observations and prestate probes.
"""
from __future__ import annotations

from typing import Final

WORKER_POST_CUTOVER_OPS_SOURCE: Final[str] = r'''import base64
import dataclasses
import hashlib
import inspect

from smart_ads.application.incident_rollback_verification import (
    verify_incident_rollback_receipt,
    verify_incident_rollback_result,
)
from smart_ads.application.stabilization_verification import (
    verify_stabilization_hour_bucket,
    verify_stabilization_period_completion,
)
from smart_ads.ports.cell_runtime import ClockAttestation

_POST_CUTOVER_INJECTED_NAMES = frozenset({"store", "signature_verifier", "require_signed"})
_POST_CUTOVER_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA
_POST_CUTOVER_CLI_DIGEST = "_cli_pinned_registry_digest"
_POST_CUTOVER_CLI_UNPINNED = "_cli_allow_unpinned"
# Every top-level P1 issuance/action instant across PR4/PR5/S13/S14/S15/S16; worker core only checks one.
_POST_CUTOVER_TS_FIELDS = (
    "accepted_at_utc acked_at_utc activated_at_utc adjudicated_at_utc admitted_at_utc assembled_at_utc attested_at_utc "
    "bucket_end_at_utc bucket_start_at_utc captured_at_utc certified_at_utc committed_at_utc completed_at_utc consumed_at_utc "
    "coverage_end_at_utc coverage_start_at_utc created_at_utc decided_at_utc drained_at_utc effective_cutover_at_utc "
    "effective_legacy_path_transition_at_utc evaluated_at_utc executed_at_utc finalized_at_utc generated_at_utc issued_at_utc "
    "log_captured_at_utc published_at_utc readback_at_utc reconciled_at_utc recorded_at_utc reserved_at_utc resolved_at_utc "
    "revalidated_at_utc toggled_at_utc transitioned_at_utc validated_at_utc verified_at_utc lower_bound_utc upper_bound_utc "
    "now_utc created_at generated_at certificate_issued_at_utc").split()
_POST_CUTOVER_TS_EXCLUDED = frozenset({"valid_until_utc", "shadow_authorization_expires_at_utc"})
_POST_CUTOVER_NESTED_TS = {"smart_ads/certification_7b_record/v1": (("candidate_execution", "retrieved_at_utc"), ("reference_execution", "retrieved_at_utc")), "smart_ads/collection_result/v1": (("retrieval_context", "retrieved_at_utc"),), "smart_ads/stabilization_hour_bucket/v1": (("monitor_heartbeat", "heartbeat_at_utc"),), "smart_ads/rollback_prestate_record/v1": (("flag_readback_probe", "probed_at_utc"), ("fallback_health_probe", "probed_at_utc"))}
_POST_CUTOVER_LIST_NESTED_TS = {"smart_ads/stabilization_hour_bucket/v1": (("flag_routing_evidence", "observed_at_utc"),)}
_EFFECT_SCHEMAS = frozenset({"smart_ads/authorization_receipt/v1", "smart_ads/authorization_reservation_record/v1", "smart_ads/execution_receipt/v1", "smart_ads/authorization_consumption_record/v1", "smart_ads/effect_proof/v1"})
_UPSTREAM_EFFECT_ACTIONS = frozenset({"provider_call_7b_candidate", "provider_call_7b_reference", "provider_operational_read", "retention_release", "retention_root_admission", "shadow_mode_enable", "rollback_toggle"})
_POST_CUTOVER_TIMELESS_SCHEMAS = frozenset({
    "smart_ads/business_calendar/v1", "smart_ads/consumer_feature_flag_contract/v1", "smart_ads/ibvi_ads_delegation_contract/v1",
    "smart_ads/legacy_seam_contract/v1", "smart_ads/legacy_seam_release/v1", "smart_ads/decomposition_manifest/v1",
    "smart_ads/native_request_projection/v1", "smart_ads/pipeboard_phase1_contract/v1", "smart_ads/expected_resource_inventory/v1",
    "smart_ads/tolerance_profile/v1", "smart_ads/operational_read_evidence/v1", "smart_ads/sanitized_candidate_fact_set/v1",
    "smart_ads/certification_record/v1", "smart_ads/finding/v1", "smart_ads/formula_bundle/v1", "smart_ads/base_metric_definition/v1",
    "smart_ads/gate2_authority_policy/v1", "smart_ads/protected_merge_evidence/v1", "smart_ads/analysis_execution/v1",
    "smart_ads/analysis_policy/v1", "smart_ads/analysis_replay_input_bundle/v1", "smart_ads/analysis_result/v1", "smart_ads/analysis_result_schema/v1",
})
_ACTIONS_ALL = ("cutover_execution", "incident_rollback", "readiness_attestation_sign", "deployment_config_apply", "workload_identity_provision")
_AUTH_ROLES = {"cutover_execution": "cutover_authorizer", "incident_rollback": "incident_rollback_authorizer", "readiness_attestation_sign": "readiness_authorizer", "deployment_config_apply": "readiness_authorizer", "workload_identity_provision": "readiness_authorizer"}
_EXEC_ROLES = {"cutover_execution": "cutover_executor", "incident_rollback": "rollback_executor", "readiness_attestation_sign": "readiness_attestation_executor", "deployment_config_apply": "deployment_verifier", "workload_identity_provision": "workload_identity_verifier"}
_POST_CUTOVER_EFFECT_ROLES = {
    **{("smart_ads/authorization_receipt/v1", a): r for a, r in _AUTH_ROLES.items()},
    **{("smart_ads/execution_receipt/v1", a): r for a, r in _EXEC_ROLES.items()},
    **{("smart_ads/authorization_reservation_record/v1", a): "reservation_service" for a in _ACTIONS_ALL},
    **{("smart_ads/authorization_consumption_record/v1", a): "consumption_ledger" for a in _ACTIONS_ALL},
    **{("smart_ads/effect_proof/v1", a): "readiness_builder" for a in _ACTIONS_ALL},
}
_POST_CUTOVER_MODE_ROLES = {f"smart_ads/{k}": v for k, v in {
    "rollback_prestate_record/v1": "rollback_verifier", "rollback_toggle_event/v1": "toggle_executor",
    "feature_flag_ack_record/v1": "hermes_runtime", "rollback_drain_record/v1": "routing_runtime",
    "feature_flag_readback_record/v1": "hermes_runtime", "rollback_query_log/v1": "rollback_verifier",
}.items()}
_POST_CUTOVER_SIGN_ROLES = {f"smart_ads/{k}": v for k, v in {
    "stabilization_hour_bucket/v1": "monitoring_verifier", "stabilization_period_completion_record/v1": "stabilization_verifier",
    "cutover_execution_result/v1": "cutover_executor", "gate4_verification_record/v1": "gate4_verifier",
    "gate4_freshness_profile/v1": "gate4_policy_owner", "live_certification_head/v1": "certification_head_service",
    "live_certification_transition/v1": "certification_transition_authority", "live_certification_certificate/v1": "certification_transition_authority",
    "incident_rollback_result/v1": "rollback_executor", "incident_rollback_receipt/v1": "rollback_verifier",
    "consumer_deployment_readback/v1": "hermes_deployment_surface_verifier", "clock_attestation/v1": "clock",
    "capability_invalidation_transition/v1": "capability_registry_authority", "consumer_feature_flag_contract/v1": "consumer_routing_verifier",
    "migration_manifest/v1": "readiness_builder", "manifest_validation_record/v1": "readiness_validator",
    "readiness_attestation_payload/v1": "readiness_validator", "readiness_attestation/v1": "readiness_attestor",
    "deployment_config_execution_result/v1": "deployment_verifier", "workload_identity_execution_result/v1": "workload_identity_verifier",
    "legacy_seam_release/v1": "protected_release_verifier", "ibvi_ads_delegation_contract/v1": "consumer_routing_verifier",
}.items()}
_HISTORICAL_ROLE_ACTIONS = {f"smart_ads/{k}": v for k, v in {
    "key_authorization_registry/v1": ("trust_anchor", "registry_issue"), "gate2_authority_policy/v1": ("trust_anchor", "policy_issue"),
    "protected_merge_evidence/v1": ("trust_anchor", "merge_evidence_issue"), "gate2_approval_receipt/v1": ("gate2_approver", "gate2_approve"),
    "migration_run_context/v1": ("trust_anchor", "run_context_initialize"), "delivery_mode_decision_receipt/v1": ("gate2_approver", "delivery_mode_decide"),
    "legacy_step2_implementation_evidence/v1": ("trust_anchor", "legacy_step2_evidence_resolve"), "artifact_contract_inventory/v1": ("trust_anchor", "contract_inventory_issue"),
    "current_key_state/v1": ("trust_anchor", "current_key_state_issue"), "current_key_state_head/v1": ("trust_anchor", "current_key_state_head_issue"),
    "decomposition_manifest/v1": ("decomposition_owner", "decomposition_manifest_issue"), "decomposition_manifest_head/v1": ("decomposition_head_service", "decomposition_head_publish"),
    "sealed_sandbox_profile/v1": ("security_owner", "sealed_sandbox_profile_issue"), "wheel_build_provenance/v1": ("build_provenance_verifier", "wheel_build_provenance_issue"),
    "wheel_boundary_report/v1": ("build_boundary_verifier", "wheel_boundary_report_issue"), "mcp_rejection_matrix_report/v1": ("security_verifier", "mcp_rejection_matrix_report_issue"),
    "negative_security_test_report/v1": ("7a_verifier", "negative_security_test_report_issue"), "certification_7a_record/v1": ("independent_7a_verifier", "certification_7a_record_issue"),
    "gov1_convergence_record/v1": ("gov1_convergence_verifier", "gov1_convergence_record_issue"), "pipeboard_phase1_contract/v1": ("provider_port_policy_owner", "pipeboard_phase1_contract_issue"),
    "private_registry_snapshot/v1": ("registry_publisher", "private_registry_snapshot_issue"), "expected_resource_inventory/v1": ("private_registry_publisher", "expected_resource_inventory_issue"),
    "git_artifact_provenance/v1": ("git_provenance_verifier", "git_artifact_provenance_issue"),
}.items()}
_PIN_REGISTRY_ROLES = {"delivery_decision_owner": "gate2_approver"}
_PIN_ROLE_SCHEMAS = {"delivery_decision_owner": "smart_ads/delivery_mode_decision_receipt/v1", "registry_publisher": "smart_ads/private_registry_snapshot/v1"}
_IMMUTABLE_KEY_FIELDS = ("public_key_base64", "public_key_sha256", "principal", "tenant", "role", "validity")
_LIFECYCLE_NEXT = {"active": frozenset({"active", "revoked", "expired"}), "revoked": frozenset({"revoked"}), "expired": frozenset({"expired"})}
_KEY_REGISTRY_DOMAIN = "SMART-ADS:KEY-REGISTRY:V1\n"
_POST_CUTOVER_SCHEMA_TS_FIELDS = {f"smart_ads/{k}": v for k, v in {
    "stabilization_hour_bucket/v1": ("evaluated_at_utc",), "stabilization_period_completion_record/v1": ("completed_at_utc",),
    "incident_rollback_result/v1": ("effective_legacy_path_transition_at_utc", "completed_at_utc"), "incident_rollback_receipt/v1": ("completed_at_utc",),
    "cutover_execution_result/v1": ("effective_cutover_at_utc",), "gate4_verification_record/v1": ("verified_at_utc",),
    "gate4_freshness_profile/v1": ("issued_at_utc",), "live_certification_head/v1": ("published_at_utc",),
    "live_certification_transition/v1": ("finalized_at_utc",), "live_certification_certificate/v1": ("certificate_issued_at_utc", "issued_at_utc"),
    "authorization_receipt/v1": ("issued_at_utc",), "authorization_reservation_record/v1": ("reserved_at_utc",),
    "execution_receipt/v1": ("executed_at_utc",), "authorization_consumption_record/v1": ("consumed_at_utc",),
    "effect_proof/v1": ("verified_at_utc",), "rollback_prestate_record/v1": ("recorded_at_utc",),
    "rollback_toggle_event/v1": ("toggled_at_utc",), "feature_flag_ack_record/v1": ("acked_at_utc",),
    "rollback_drain_record/v1": ("drained_at_utc",), "feature_flag_readback_record/v1": ("readback_at_utc",),
    "rollback_query_log/v1": ("log_captured_at_utc",), "consumer_deployment_readback/v1": ("captured_at_utc",),
    "clock_attestation/v1": ("now_utc", "issued_at_utc"), "capability_invalidation_transition/v1": ("transitioned_at_utc",),
    "migration_manifest/v1": ("generated_at_utc",), "manifest_validation_record/v1": ("validated_at_utc",),
    "readiness_attestation_payload/v1": ("finalized_at_utc",), "readiness_attestation/v1": ("attested_at_utc",),
    "deployment_config_execution_result/v1": ("verified_at_utc",),
}.items()}
_PRE_ACTIONS = ("cutover_execution", "readiness_attestation_sign", "deployment_config_apply", "workload_identity_provision")
_COMMON_PIN_GRANTS = {
    "cutover_authorizer": (("smart_ads/authorization_receipt/v1", "cutover_execution"),),
    "reservation_service": tuple(("smart_ads/authorization_reservation_record/v1", a) for a in _PRE_ACTIONS),
    "cutover_executor": (("smart_ads/execution_receipt/v1", "cutover_execution"), ("smart_ads/cutover_execution_result/v1", "sign")),
    "consumption_ledger": tuple(("smart_ads/authorization_consumption_record/v1", a) for a in _PRE_ACTIONS),
    "readiness_builder": (*(("smart_ads/effect_proof/v1", a) for a in _PRE_ACTIONS), ("smart_ads/migration_manifest/v1", "sign")),
    "readiness_validator": (("smart_ads/manifest_validation_record/v1", "sign"), ("smart_ads/readiness_attestation_payload/v1", "sign")),
    "readiness_authorizer": tuple(("smart_ads/authorization_receipt/v1", a) for a in _PRE_ACTIONS[1:]),
    "readiness_attestation_executor": (("smart_ads/execution_receipt/v1", "readiness_attestation_sign"),),
    "readiness_attestor": (("smart_ads/readiness_attestation/v1", "sign"),), "gate4_policy_owner": (("smart_ads/gate4_freshness_profile/v1", "sign"),),
    "gate4_verifier": (("smart_ads/gate4_verification_record/v1", "sign"),), "certification_head_service": (("smart_ads/live_certification_head/v1", "sign"),),
    "certification_transition_authority": (("smart_ads/live_certification_certificate/v1", "sign"), ("smart_ads/live_certification_transition/v1", "sign")),
    "monitoring_verifier": (("smart_ads/stabilization_hour_bucket/v1", "sign"),), "protected_release_verifier": (("smart_ads/legacy_seam_release/v1", "sign"),),
    "deployment_verifier": (("smart_ads/execution_receipt/v1", "deployment_config_apply"), ("smart_ads/deployment_config_execution_result/v1", "sign")),
    "workload_identity_verifier": (("smart_ads/execution_receipt/v1", "workload_identity_provision"), ("smart_ads/workload_identity_execution_result/v1", "sign")),
    "delivery_decision_owner": (("smart_ads/delivery_mode_decision_receipt/v1", "delivery_mode_decide"),),
    "registry_publisher": (("smart_ads/private_registry_snapshot/v1", "private_registry_snapshot_issue"),),
    "hermes_deployment_surface_verifier": (("smart_ads/consumer_deployment_readback/v1", "sign"),),
    "consumer_routing_verifier": (("smart_ads/consumer_feature_flag_contract/v1", "sign"), ("smart_ads/ibvi_ads_delegation_contract/v1", "sign")),
    "clock": (("smart_ads/clock_attestation/v1", "sign"),),
}
_STAB_PIN_GRANTS = {**_COMMON_PIN_GRANTS, "stabilization_verifier": (("smart_ads/stabilization_period_completion_record/v1", "sign"),)}
_INC_PIN_GRANTS = {
    **_COMMON_PIN_GRANTS,
    "incident_rollback_authorizer": (("smart_ads/authorization_receipt/v1", "incident_rollback"),),
    "reservation_service": (*_COMMON_PIN_GRANTS["reservation_service"], ("smart_ads/authorization_reservation_record/v1", "incident_rollback")),
    "consumption_ledger": (*_COMMON_PIN_GRANTS["consumption_ledger"], ("smart_ads/authorization_consumption_record/v1", "incident_rollback")),
    "readiness_builder": (*_COMMON_PIN_GRANTS["readiness_builder"], ("smart_ads/effect_proof/v1", "incident_rollback")),
    "rollback_executor": (("smart_ads/execution_receipt/v1", "incident_rollback"), ("smart_ads/incident_rollback_result/v1", "sign")),
    "toggle_executor": (("smart_ads/rollback_toggle_event/v1", "incident_rollback"),),
    "hermes_runtime": (("smart_ads/feature_flag_ack_record/v1", "incident_rollback"), ("smart_ads/feature_flag_readback_record/v1", "incident_rollback")),
    "routing_runtime": (("smart_ads/rollback_drain_record/v1", "incident_rollback"),),
    "rollback_verifier": (("smart_ads/rollback_prestate_record/v1", "incident_rollback"), ("smart_ads/rollback_query_log/v1", "incident_rollback"), ("smart_ads/incident_rollback_receipt/v1", "sign")),
    "capability_registry_authority": (("smart_ads/capability_invalidation_transition/v1", "sign"),),
}
_PIN_GRANTS_BY_VERIFIED = {
    "stabilization_hour_bucket": _STAB_PIN_GRANTS, "stabilization_period_completion_record": _STAB_PIN_GRANTS,
    "incident_rollback_result": _INC_PIN_GRANTS, "incident_rollback_receipt": _INC_PIN_GRANTS,
}


def _post_cutover_expected_role_action(envelope: Mapping[str, Any]) -> tuple[str | None, str | None, str]:
    schema_id = envelope["$schema"]
    for pin_role, pinned_schema in _PIN_ROLE_SCHEMAS.items():
        if schema_id == pinned_schema:
            reg_role, exp_act = _HISTORICAL_ROLE_ACTIONS[schema_id]
            return pin_role, reg_role, exp_act
    if schema_id in _HISTORICAL_ROLE_ACTIONS:
        reg_role, exp_act = _HISTORICAL_ROLE_ACTIONS[schema_id]
        return None, reg_role, exp_act
    if schema_id in _POST_CUTOVER_SIGN_ROLES:
        role = _POST_CUTOVER_SIGN_ROLES[schema_id]
        return role, role, "sign"
    if schema_id in _POST_CUTOVER_MODE_ROLES:
        mode = envelope.get("rollback_mode")
        if mode == "incident_rollback":
            role = _POST_CUTOVER_MODE_ROLES[schema_id]
            return role, role, "incident_rollback"
        if mode == "rollback_test":
            return None, None, "rollback_test"
        raise ClosedValidationError(f"verifier: unexpected rollback_mode {mode!r} for {schema_id!r}")
    if schema_id in _EFFECT_SCHEMAS:
        action = envelope.get("action")
        role = _POST_CUTOVER_EFFECT_ROLES.get((schema_id, action)) if type(action) is str else None
        if role is not None:
            return role, role, action
        if type(action) is str and action in _UPSTREAM_EFFECT_ACTIONS:
            return None, None, action
        raise ClosedValidationError(f"verifier: disallowed schema/action ({schema_id!r}, {action!r})")
    if schema_id in _ALLOWED_P1_PREFIXES:
        return None, None, "sign"
    raise ClosedValidationError(f"verifier: disallowed schema/action ({schema_id!r}, 'sign')")


def _has_exact_action_grant(entry: Mapping[str, Any], schema_id: str, action: str) -> bool:
    allowed = entry.get("allowed_actions")
    return isinstance(allowed, list) and any(isinstance(i, Mapping) and i.get("schema") == schema_id and i.get("action") == action for i in allowed)

def _check_entry_role_action(entry: Mapping[str, Any], *, schema_id: str, expected_role: str, expected_action: str, label: str) -> None:
    if entry.get("role") != expected_role:
        raise ClosedValidationError(f"{label}: registry role {entry.get('role')!r} != {expected_role!r}")
    if not _has_exact_action_grant(entry, schema_id, expected_action):
        raise ClosedValidationError(f"{label}: registry signer lacks grant ({schema_id!r}, {expected_action!r})")

def _validate_registry_anchor(reg_doc: Mapping[str, Any]) -> None:
    if type(reg_doc.get("trust_anchor_id")) is not str or not reg_doc["trust_anchor_id"].strip() or type(reg_doc.get("epoch")) is not int or reg_doc["epoch"] < 1:
        raise ClosedValidationError("key_authorization_registry: invalid trust_anchor_id or epoch")
    ri = reg_doc.get("integrity")
    if not isinstance(ri, Mapping) or ri.get("key_registry_snapshot_locator") is not None or ri.get("content_digest") != p1_content_digest(reg_doc):
        raise ClosedValidationError("key_authorization_registry: expected valid anchor-signed integrity")
    validate_ed25519_key_id(ri.get("key_id"), field_name="registry.integrity.key_id")
    decode_strict_base64(ri.get("signature_base64"), field_name="registry.integrity.signature_base64", expected_len=64)


def _verify_registry_sig(reg_doc: Mapping[str, Any], raw32: bytes) -> None:
    sig64 = decode_strict_base64(reg_doc["integrity"]["signature_base64"], field_name="registry.integrity.signature_base64", expected_len=64)
    _verify_openssl_ed25519(raw32, p1_signing_message(reg_doc, _KEY_REGISTRY_DOMAIN), sig64, timeout=10)


def _extract_anchor_info(reg_doc: Mapping[str, Any]) -> tuple[bytes, Mapping[str, Any]] | None:
    entries = reg_doc.get("entries")
    kid = reg_doc["integrity"]["key_id"]
    if not isinstance(entries, list):
        return None
    matches = [e for e in entries if isinstance(e, Mapping) and e.get("key_id") == kid]
    if not matches:
        return None
    entry = matches[0]
    if entry.get("role") != "trust_anchor" or not _has_exact_action_grant(entry, _KEY_REGISTRY_SCHEMA, "registry_issue"):
        raise ClosedValidationError("key_authorization_registry: anchor entry must have trust_anchor role and registry_issue grant")
    ts_us = parse_timestamp_utc_micros(reg_doc["issued_at_utc"], field_name="registry.issued_at_utc", allow_whole_seconds=True)
    raw32 = _validate_registry_entry(entry, key_id=kid, schema_id=_KEY_REGISTRY_SCHEMA, env_ts_us=ts_us)
    _verify_registry_sig(reg_doc, raw32)
    return raw32, entry["validity"]


def _verify_registry_lineage_pair(older: Mapping[str, Any], newer: Mapping[str, Any]) -> None:
    if older["epoch"] >= newer["epoch"]:
        raise ClosedValidationError("key_authorization_registry: lineage epochs must increase")
    if parse_timestamp_utc_micros(older["issued_at_utc"], field_name="older.issued_at_utc", allow_whole_seconds=True) > parse_timestamp_utc_micros(newer["issued_at_utc"], field_name="newer.issued_at_utc", allow_whole_seconds=True):
        raise ClosedValidationError("key_authorization_registry: lineage issued_at_utc went backwards")
    old_e, new_e = older.get("entries"), newer.get("entries")
    if not isinstance(old_e, list) or not isinstance(new_e, list):
        raise ClosedValidationError("key_authorization_registry: lineage requires entries lists")
    by_old = {e["key_id"]: e for e in old_e if isinstance(e, Mapping) and type(e.get("key_id")) is str}
    by_new = {e["key_id"]: e for e in new_e if isinstance(e, Mapping) and type(e.get("key_id")) is str}
    if len(by_old) != len(old_e) or len(by_new) != len(new_e):
        raise ClosedValidationError("key_authorization_registry: duplicate key_id in registry lineage")
    for kid, oe in by_old.items():
        if kid not in by_new:
            raise ClosedValidationError(f"key_authorization_registry: lineage dropped historical key {kid!r}")
        ne = by_new[kid]
        if any(ne.get(f) != oe.get(f) for f in _IMMUTABLE_KEY_FIELDS):
            raise ClosedValidationError(f"key_authorization_registry: lineage mutated identity of {kid!r}")
        if ne.get("lifecycle_state") not in _LIFECYCLE_NEXT.get(str(oe.get("lifecycle_state")), ()):
            raise ClosedValidationError(f"key_authorization_registry: non-monotonic lifecycle state for {kid!r}")


class _EnumerableReadOnlyStore(ReadOnlyGuardStore):
    """Read-only verifying store that exposes immutable CAS object enumeration for S16 completeness scans."""

    def iter_object_refs(self) -> tuple[str, ...]:
        return self._inner.iter_object_refs()


class _RegistryPinnedVerifier(P1SignatureVerifierPort):
    """Multi-key trust anchor: pins registry snapshot lineage, role/action grants, and S16 timestamps."""

    def __init__(
        self, inner: P1SignatureVerifierPort, pinned_digest: str | None, *,
        expected_pins: Mapping[str, str] | None = None, required_grants: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
    ) -> None:
        if inner is None:
            raise ClosedValidationError("registry-pinned verifier: inner verifier required")
        if pinned_digest is not None:
            validate_sha256_prefixed(pinned_digest, field_name="key_registry_snapshot_digest")
        self._inner, self._pinned = inner, pinned_digest
        self._pins, self._grants = dict(expected_pins or {}), dict(required_grants or {})
        self._pinned_reg: dict[str, Any] | None = None
        self._anchor_info: tuple[bytes, Mapping[str, Any]] | None = None
        self._epochs_by_num: dict[int, dict[str, Any]] = {}
        self._reg_cache: dict[str, dict[str, Any]] = {}
        self._reconciled_regs: set[str] = set()
        self._verified_cache: set[tuple[str, str, str]] = set()

    def _reconcile_registry_pins(self, reg_doc: Mapping[str, Any], reg_digest: str) -> None:
        if reg_digest in self._reconciled_regs:
            return
        for role_name, key_id in self._pins.items():
            entry = _select_registry_entry(reg_doc, key_id=key_id)
            exp_reg_role = _PIN_REGISTRY_ROLES.get(role_name, role_name)
            if entry.get("lifecycle_state") != "active" or entry.get("role") != exp_reg_role:
                raise ClosedValidationError(f"role_key_ids[{role_name!r}]: key registry role {entry.get('role')!r} != {exp_reg_role!r}")
            for schema_id, action in self._grants.get(role_name, ()):
                if not _has_exact_action_grant(entry, schema_id, action):
                    raise ClosedValidationError(f"role_key_ids[{role_name!r}]: key lacks required grant ({schema_id!r}, {action!r})")
        self._reconciled_regs.add(reg_digest)

    def _ensure_pinned_loaded(self, store: CellObjectStorePort) -> dict[str, Any]:
        if self._pinned_reg is not None:
            return self._pinned_reg
        ref = f"cell-object:{self._pinned}"
        if not store.has_object(ref):
            raise ClosedValidationError("verifier: key registry snapshot digest does not match the pinned digest")
        pinned_loc = ArtifactLocator.from_digest(_KEY_REGISTRY_SCHEMA, str(self._pinned))
        reg_doc = _load_verified_registry(store, pinned_loc)
        _validate_registry_anchor(reg_doc)
        self._anchor_info = _extract_anchor_info(reg_doc)
        self._pinned_reg = dict(reg_doc)
        self._epochs_by_num[reg_doc["epoch"]] = self._pinned_reg
        self._reconcile_registry_pins(self._pinned_reg, str(self._pinned))
        return self._pinned_reg

    def _resolve_envelope_registry(
        self, store: CellObjectStorePort, reg_loc: ArtifactLocator, schema_id: str, ro_cached: bool,
    ) -> dict[str, Any]:
        if self._pinned is None:
            reg_doc = self._reg_cache.get(reg_loc.content_digest) if ro_cached else None
            if reg_doc is None:
                reg_doc = dict(_load_verified_registry(store, reg_loc))
                _validate_registry_anchor(reg_doc)
                if ro_cached:
                    self._reg_cache[reg_loc.content_digest] = reg_doc
            self._reconcile_registry_pins(reg_doc, reg_loc.content_digest)
            return reg_doc
        pinned_reg = self._ensure_pinned_loaded(store)
        if reg_loc.content_digest == self._pinned:
            return pinned_reg
        if self._anchor_info is None:
            raise ClosedValidationError("verifier: key registry snapshot digest does not match the pinned digest")
        cached = self._reg_cache.get(reg_loc.content_digest) if ro_cached else None
        if cached is not None:
            return cached
        hist_reg = dict(_load_verified_registry(store, reg_loc))
        _validate_registry_anchor(hist_reg)
        anchor_raw32, anchor_validity = self._anchor_info
        if hist_reg["trust_anchor_id"] != pinned_reg["trust_anchor_id"] or hist_reg["integrity"]["key_id"] != pinned_reg["integrity"]["key_id"]:
            raise ClosedValidationError("key_authorization_registry: historical snapshot signed by foreign trust anchor")
        _verify_registry_sig(hist_reg, anchor_raw32)
        h_epoch = hist_reg["epoch"]
        if h_epoch >= pinned_reg["epoch"]:
            raise ClosedValidationError("key_authorization_registry: historical epoch must strictly precede pinned epoch")
        _validate_entry_validity(anchor_validity, env_ts_us=parse_timestamp_utc_micros(hist_reg["issued_at_utc"], field_name="hist.issued_at_utc", allow_whole_seconds=True))
        if h_epoch in self._epochs_by_num and canonicalize_jcs(self._epochs_by_num[h_epoch]) != canonicalize_jcs(hist_reg):
            raise ClosedValidationError("key_authorization_registry: forked historical snapshot at same epoch")
        ordered = sorted([*self._epochs_by_num.items(), (h_epoch, hist_reg)], key=lambda kv: kv[0])
        for (_, older), (_, newer) in zip(ordered, ordered[1:]):
            _verify_registry_lineage_pair(older, newer)
        if ro_cached:
            self._epochs_by_num[h_epoch] = hist_reg
            self._reg_cache[reg_loc.content_digest] = hist_reg
        return hist_reg

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        if not isinstance(envelope, Mapping) or type(envelope.get("$schema")) is not str or type(domain_prefix) is not str:
            raise ClosedValidationError("verifier: expected envelope Mapping with $schema and str domain_prefix")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        reg_loc = integ.key_registry_snapshot_locator
        ro_cached = isinstance(store, ReadOnlyGuardStore)
        cache_key = (hashlib.sha256(canonicalize_jcs(envelope)).hexdigest(), domain_prefix, reg_loc.content_digest)
        if ro_cached and cache_key in self._verified_cache:
            return
        reg_doc = self._resolve_envelope_registry(store, reg_loc, envelope["$schema"], ro_cached)
        pin_role, reg_role, exp_action = _post_cutover_expected_role_action(envelope)
        if pin_role is not None and pin_role in self._pins and integ.key_id != self._pins[pin_role]:
            raise ClosedValidationError(f"role_key_ids[{pin_role!r}]: signer {integ.key_id!r} != pinned {self._pins[pin_role]!r}")
        entry = _select_registry_entry(reg_doc, key_id=integ.key_id)
        if reg_role is not None:
            label = f"role_key_ids[{pin_role or reg_role!r}]"
            _check_entry_role_action(entry, schema_id=envelope["$schema"], expected_role=reg_role, expected_action=exp_action, label=label)
        elif not _has_exact_action_grant(entry, envelope["$schema"], exp_action):
            raise ClosedValidationError(f"verifier: registry signer lacks grant ({envelope['$schema']!r}, {exp_action!r})")
        ts_list = _post_cutover_envelope_ts_us(envelope)
        if not ts_list:
            _validate_registry_entry(entry, key_id=integ.key_id, schema_id=envelope["$schema"], env_ts_us=None)
        pinned_reg = self._pinned_reg
        inactive_cutoff = (
            parse_timestamp_utc_micros(pinned_reg["issued_at_utc"], field_name="pinned.issued_at_utc", allow_whole_seconds=True)
            if pinned_reg is not None and reg_doc["epoch"] < pinned_reg["epoch"] and _select_registry_entry(pinned_reg, key_id=integ.key_id).get("lifecycle_state") != "active"
            else None
        )
        for ts_us in ts_list:
            _check_registry_issued_before_envelope(reg_doc, ts_us)
            _validate_registry_entry(entry, key_id=integ.key_id, schema_id=envelope["$schema"], env_ts_us=ts_us)
            if inactive_cutoff is not None and ts_us > inactive_cutoff:
                raise ClosedValidationError(f"verifier: historical key {integ.key_id!r} inactive after pinned registry issuance")
        self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
        if ro_cached:
            self._verified_cache.add(cache_key)


def _post_cutover_ts_candidates(envelope: Mapping[str, Any]) -> list[tuple[str, object]]:
    """Signing/action instants for known schemas (excluding historical refs), plus nested & fallback instants."""
    schema_id = envelope["$schema"]
    names = list(_POST_CUTOVER_SCHEMA_TS_FIELDS[schema_id]) if schema_id in _POST_CUTOVER_SCHEMA_TS_FIELDS else list(_POST_CUTOVER_TS_FIELDS) + sorted(k for k in envelope if type(k) is str and k.endswith("_at_utc") and k not in _POST_CUTOVER_TS_FIELDS)
    found = [(f"envelope.{n}", envelope[n]) for n in names if n not in _POST_CUTOVER_TS_EXCLUDED and envelope.get(n) is not None]
    for parent, child in _POST_CUTOVER_NESTED_TS.get(schema_id, ()):
        if isinstance((sub := envelope.get(parent)), Mapping) and sub.get(child) is not None:
            found.append((f"envelope.{parent}.{child}", sub[child]))
    for parent, child in _POST_CUTOVER_LIST_NESTED_TS.get(schema_id, ()):
        if isinstance((items := envelope.get(parent)), (list, tuple)):
            found.extend((f"envelope.{parent}[{i}].{child}", it[child]) for i, it in enumerate(items) if isinstance(it, Mapping) and it.get(child) is not None)
    return found

def _post_cutover_envelope_ts_us(envelope: Mapping[str, Any]) -> list[int]:
    stamps = sorted({parse_timestamp_utc_micros(raw, field_name=label, allow_whole_seconds=True) for label, raw in _post_cutover_ts_candidates(envelope)})
    if not stamps and envelope["$schema"] not in _POST_CUTOVER_TIMELESS_SCHEMAS:
        raise ClosedValidationError(f"verifier: signed envelope {envelope['$schema']} carries no recognized timestamp")
    return stamps

def _post_cutover_coerce_value(value: object, *, require_signed: bool) -> object:
    if isinstance(value, Mapping):
        sid = value.get("$schema")
        if sid == _POST_CUTOVER_LOCATOR_SCHEMA:
            return _parse_locator(value)
        if sid == ClockAttestation.SCHEMA:
            return ClockAttestation.from_dict(value, require_signed=require_signed)
        return {k: _post_cutover_coerce_value(v, require_signed=require_signed) for k, v in value.items()}
    return tuple(_post_cutover_coerce_value(v, require_signed=require_signed) for v in value) if isinstance(value, list) else value

def _post_cutover_split_params(raw: Mapping[str, Any]) -> tuple[dict[str, Any], str | None, bool]:
    """Separate the CLI-attached trust settings from caller params and reject every reserved name."""
    params, digest, cli_unpinned = dict(raw), dict(raw).get(_POST_CUTOVER_CLI_DIGEST), dict(raw).get(_POST_CUTOVER_CLI_UNPINNED, False)
    params.pop(_POST_CUTOVER_CLI_DIGEST, None)
    params.pop(_POST_CUTOVER_CLI_UNPINNED, None)
    if type(cli_unpinned) is not bool:
        raise ClosedValidationError(f"{_POST_CUTOVER_CLI_UNPINNED}: expected bool")
    if cli_unpinned and digest is not None:
        raise ClosedValidationError("_cli_allow_unpinned: contradicts _cli_pinned_registry_digest")
    if digest is not None:
        validate_sha256_prefixed(digest, field_name=_POST_CUTOVER_CLI_DIGEST)
    if clash := sorted(k for k in params if k in _POST_CUTOVER_INJECTED_NAMES):
        raise ClosedValidationError(f"params: worker-injected names forbidden: {clash}")
    if owned := sorted(k for k in params if k.startswith("_cli_") or k == "allow_unpinned"):
        raise ClosedValidationError(f"params: CLI-owned names forbidden: {owned}")
    return params, digest, cli_unpinned

def _post_cutover_extract_pins(params: Mapping[str, Any]) -> dict[str, str]:
    roles = params.get("role_key_ids")
    pins = {rk: kv for rk, kv in roles.items() if type(rk) is str and type(kv) is str} if isinstance(roles, Mapping) else {}
    for pname, rname in (("expected_clock_key_id", "clock"), ("expected_capability_registry_key_id", "capability_registry_authority")):
        if type(val := params.get(pname)) is str and rname not in pins:
            pins[rname] = val
    return pins

def _post_cutover_trust(
    ctx: Mapping[str, Any], digest: str | None, allow_unpinned: bool,
    *, expected_pins: Mapping[str, str], required_grants: Mapping[str, tuple[tuple[str, str], ...]],
) -> dict[str, Any]:
    """Build the registry-pinned verifier; signed mode needs the digest unless explicitly unpinned."""
    if not ctx["require_signed"]:
        if digest is not None:
            raise ClosedValidationError("key_registry_snapshot_digest: contradicts unsigned mode (digest would be ignored)")
        return {"verifier": ctx["verifier"], "pinned": False}
    if digest is None and not allow_unpinned:
        raise ClosedValidationError("key_registry_snapshot_digest: required when signed (or pass allow_unpinned)")
    return {"verifier": _RegistryPinnedVerifier(ctx["verifier"], digest, expected_pins=expected_pins, required_grants=required_grants), "pinned": digest is not None}

def _post_cutover_bind_kwargs(fn: Callable[..., Any], params: Mapping[str, Any], bound: Mapping[str, Any]) -> dict[str, Any]:
    bindable = [(n, p) for n, p in inspect.signature(fn).parameters.items() if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    known = {n for n, _ in bindable if n not in _POST_CUTOVER_INJECTED_NAMES and n != "allow_unpinned"}
    if unknown := sorted(k for k in params if k not in known):
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    special = {"allow_unpinned": bound["allow_unpinned"], "require_signed": bound["require_signed"], "store": bound["ro_store"], "signature_verifier": bound["verifier"]}
    kwargs: dict[str, Any] = {}
    for name, param in bindable:
        if name in special:
            kwargs[name] = special[name]
        elif name in params:
            kwargs[name] = _post_cutover_coerce_value(params[name], require_signed=bound["require_signed"])
        elif param.default is inspect.Parameter.empty:
            raise ClosedValidationError(f"params: missing required argument {name!r}")
    return kwargs

def _post_cutover_jsonable(obj: object) -> object:
    if obj is None or type(obj) in (bool, int, str):
        return obj
    if type(obj) is bytes:
        return base64.b64encode(obj).decode("ascii")
    if callable(to_dict := getattr(obj, "to_dict", None)):
        return _post_cutover_jsonable(to_dict())
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _post_cutover_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Mapping):
        return {str(k): _post_cutover_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_post_cutover_jsonable(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted(_post_cutover_jsonable(v) for v in obj)
    raise ClosedValidationError(f"verifier result not JSON-serializable: {type(obj).__name__}")


def _post_cutover_run_verifier(fn: Callable[..., Any], name: str, ctx: Mapping[str, Any]) -> dict[str, Any]:
    params, digest, allow_unpinned = _post_cutover_split_params(ctx["params"])
    trust = _post_cutover_trust(ctx, digest, allow_unpinned, expected_pins=_post_cutover_extract_pins(params), required_grants=_PIN_GRANTS_BY_VERIFIED[name])
    require_signed = ctx["require_signed"]
    ro_store = _EnumerableReadOnlyStore(ctx["store"], verifier=trust["verifier"], require_signed=require_signed)
    bound = {"ro_store": ro_store, "verifier": trust["verifier"], "require_signed": require_signed, "allow_unpinned": allow_unpinned}
    result = fn(**_post_cutover_bind_kwargs(fn, params, bound))
    return {
        "status": "PASS" if (require_signed and trust["pinned"] and not allow_unpinned) else "UNANCHORED_DIAGNOSTIC",
        "verified": name, "require_signed": require_signed, "registry_pinned": trust["pinned"],
        "roles_and_identities_pinned": bool(require_signed and not allow_unpinned),
        "pinned_registry_digest": digest if trust["pinned"] else None, "allow_unpinned": allow_unpinned,
        "result": _post_cutover_jsonable(result), "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }

def _run_post_cutover_worker_main(action_handlers: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]]) -> int:
    try:
        req = loads_strict_json(sys.stdin.read())
        if type(req) is not dict or type(req.get("action")) is not str or req["action"] not in action_handlers or type(req.get("params")) is not dict:
            raise ClosedValidationError("invalid worker request or action")
        require_signed, pubkey_b64 = bool(req.get("require_signed", False)), req.get("pubkey_raw_base64")
        verifier = OpenSslP1SignatureVerifier(pubkey_b64) if require_signed or pubkey_b64 is not None else None
        ctx = {"req": req, "store": FilesystemCellObjectStore(req["store_root"], read_only=True), "verifier": verifier, "params": req["params"], "require_signed": require_signed, "duckdb_timeout": req.get("duckdb_timeout", 30)}
        print(canonicalize_jcs(action_handlers[req["action"]](ctx)).decode("utf-8"))
        return 0
    except (ClosedValidationError, ValueError, KeyError, TypeError) as exc:
        print(canonicalize_jcs({"status": "FAIL", "error": str(exc)}).decode("utf-8"))
        return 1

def _op_verify_stabilization_hour_bucket(ctx: Mapping[str, Any]) -> dict[str, Any]:
    if ctx["params"].get("require_healthy") is False:
        raise ClosedValidationError("verify_stabilization_hour_bucket: CLI requires require_healthy=True")
    return _post_cutover_run_verifier(verify_stabilization_hour_bucket, "stabilization_hour_bucket", ctx)

def _op_verify_stabilization_period_completion(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _post_cutover_run_verifier(verify_stabilization_period_completion, "stabilization_period_completion_record", ctx)

def _op_verify_incident_rollback_result(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _post_cutover_run_verifier(verify_incident_rollback_result, "incident_rollback_result", ctx)

def _op_verify_incident_rollback_receipt(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _post_cutover_run_verifier(verify_incident_rollback_receipt, "incident_rollback_receipt", ctx)

POST_CUTOVER_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType({
    "verify_stabilization_hour_bucket": _op_verify_stabilization_hour_bucket,
    "verify_stabilization_period_completion": _op_verify_stabilization_period_completion,
    "verify_incident_rollback_result": _op_verify_incident_rollback_result,
    "verify_incident_rollback_receipt": _op_verify_incident_rollback_receipt,
})

if __name__ == "__main__":
    raise SystemExit(_run_post_cutover_worker_main(POST_CUTOVER_ACTION_HANDLERS))
'''
