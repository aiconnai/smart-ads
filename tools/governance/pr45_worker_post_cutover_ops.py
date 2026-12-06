"""Embedded Subprojeto 16 post-cutover stabilization & incident-rollback worker handlers for `--wheel`.

Binds the 4 S16 verifiers (stabilization hour bucket, stabilization period completion, incident rollback result and
incident rollback receipt) inside the isolated wheel subprocess with full multi-key registry pinning and timestamp
bounds across nested heartbeats, routing observations and prestate probes.
"""
from __future__ import annotations

from typing import Final

WORKER_POST_CUTOVER_LIB_SOURCE: Final[str] = r'''import base64, dataclasses, hashlib, inspect
from smart_ads.adapters.consumer.routing_analyzer import Cpython312AstConsumerRoutingAnalyzer
from smart_ads.application.gate4_cutover_verification import ExpectedGate4VerifierIdentity
from smart_ads.application.incident_rollback_verification import verify_incident_rollback_receipt, verify_incident_rollback_result
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity
from smart_ads.application.stabilization_verification import verify_stabilization_hour_bucket, verify_stabilization_period_completion
from smart_ads.ports.cell_runtime import ClockAttestation

_POST_CUTOVER_INJECTED_NAMES = frozenset({"store", "signature_verifier", "require_signed", "routing_analyzer"})
_POST_CUTOVER_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA
_POST_CUTOVER_CLI_DIGEST, _POST_CUTOVER_CLI_HEAD, _POST_CUTOVER_CLI_UNPINNED, _POST_CUTOVER_CLI_PRE_HEADS = "_cli_pinned_registry_digest", "_cli_current_key_state_head_digest", "_cli_allow_unpinned", "_cli_pre_head_registry_digests"
_KEY_STATE_SCHEMA, _KEY_STATE_HEAD_SCHEMA = "smart_ads/current_key_state/v1", "smart_ads/current_key_state_head/v1"
_KEY_STATE_DOMAIN, _KEY_HEAD_DOMAIN = "SMART-ADS:CURRENT-KEY-STATE:V1\n", "SMART-ADS:CURRENT-KEY-HEAD:V1\n"
_KEY_HEAD_KEYS = frozenset("$schema trust_anchor_id cell_id issued_at_utc valid_until_utc maximum_age_seconds epoch current_state_locator current_state_digest predecessor_head_locator predecessor_head_digest integrity".split())
_KEY_STATE_KEYS = frozenset("$schema trust_anchor_id cell_id issued_at_utc valid_until_utc maximum_age_seconds epoch registry_locator predecessor_state_locator key_states integrity".split())
# Every top-level P1 issuance/action instant across PR4/PR5/S13/S14/S15/S16; worker core only checks one.
_POST_CUTOVER_TS_FIELDS = "accepted_at_utc acked_at_utc activated_at_utc adjudicated_at_utc admitted_at_utc assembled_at_utc attested_at_utc bucket_end_at_utc bucket_start_at_utc captured_at_utc certified_at_utc committed_at_utc completed_at_utc consumed_at_utc coverage_end_at_utc coverage_start_at_utc created_at_utc decided_at_utc drained_at_utc effective_cutover_at_utc effective_legacy_path_transition_at_utc evaluated_at_utc executed_at_utc finalized_at_utc generated_at_utc issued_at_utc log_captured_at_utc published_at_utc readback_at_utc reconciled_at_utc recorded_at_utc reserved_at_utc resolved_at_utc revalidated_at_utc toggled_at_utc transitioned_at_utc validated_at_utc verified_at_utc lower_bound_utc upper_bound_utc now_utc created_at generated_at certificate_issued_at_utc".split()
_POST_CUTOVER_TS_EXCLUDED = frozenset({"valid_until_utc", "shadow_authorization_expires_at_utc"})
_POST_CUTOVER_NESTED_TS = {"smart_ads/certification_7b_record/v1": (("candidate_execution", "retrieved_at_utc"), ("reference_execution", "retrieved_at_utc")), "smart_ads/collection_result/v1": (("retrieval_context", "retrieved_at_utc"),), "smart_ads/rollback_prestate_record/v1": (("flag_readback_probe", "probed_at_utc"), ("fallback_health_probe", "probed_at_utc"))}
_POST_CUTOVER_LIST_NESTED_TS = {}
_EFFECT_SCHEMAS = frozenset({"smart_ads/authorization_receipt/v1", "smart_ads/authorization_reservation_record/v1", "smart_ads/execution_receipt/v1", "smart_ads/authorization_consumption_record/v1", "smart_ads/effect_proof/v1"})
_UPSTREAM_EFFECT_ACTIONS = frozenset({"provider_call_7b_candidate", "provider_call_7b_reference", "provider_operational_read", "retention_release", "retention_root_admission", "shadow_mode_enable", "rollback_toggle"})
_POST_CUTOVER_TIMELESS_SCHEMAS = frozenset(f"smart_ads/{k}/v1" for k in "business_calendar consumer_feature_flag_contract ibvi_ads_delegation_contract legacy_seam_contract legacy_seam_release decomposition_manifest native_request_projection pipeboard_phase1_contract expected_resource_inventory tolerance_profile operational_read_evidence sanitized_candidate_fact_set certification_record finding formula_bundle base_metric_definition gate2_authority_policy protected_merge_evidence analysis_execution analysis_policy analysis_replay_input_bundle analysis_result analysis_result_schema".split())
_ACTIONS_ALL = ("cutover_execution", "incident_rollback", "readiness_attestation_sign", "deployment_config_apply", "workload_identity_provision")
_AUTH_ROLES = {"cutover_execution": "cutover_authorizer", "incident_rollback": "incident_rollback_authorizer", "readiness_attestation_sign": "readiness_authorizer", "deployment_config_apply": "readiness_authorizer", "workload_identity_provision": "readiness_authorizer", "provider_call_7b_candidate": "readiness_authorizer", "provider_call_7b_reference": "readiness_authorizer", "retention_root_admission": "retention_authority", "retention_release": "retention_authority"}
_EXEC_ROLES = {"cutover_execution": "cutover_executor", "incident_rollback": "rollback_executor", "readiness_attestation_sign": "readiness_attestation_executor", "deployment_config_apply": "deployment_verifier", "workload_identity_provision": "workload_identity_verifier", "provider_call_7b_candidate": "candidate_execution", "provider_call_7b_reference": "reference_execution", "retention_root_admission": "retention_executor", "retention_release": "retention_executor"}
_POST_CUTOVER_EFFECT_ROLES = {**{(f"smart_ads/authorization_receipt/v1", a): r for a, r in _AUTH_ROLES.items()}, **{(f"smart_ads/execution_receipt/v1", a): r for a, r in _EXEC_ROLES.items()}, **{(f"smart_ads/{s}/v1", a): r for s, r in (("authorization_reservation_record", "reservation_service"), ("authorization_consumption_record", "consumption_ledger"), ("effect_proof", "readiness_builder")) for a in (*_ACTIONS_ALL, "shadow_mode_enable", "rollback_toggle", "provider_call_7b_candidate", "provider_call_7b_reference", "retention_root_admission", "retention_release")}}
_POST_CUTOVER_MODE_ROLES = {f"smart_ads/{k}": v for k, v in {"rollback_prestate_record/v1": "rollback_verifier", "rollback_toggle_event/v1": "toggle_executor", "feature_flag_ack_record/v1": "hermes_runtime", "rollback_drain_record/v1": "routing_runtime", "feature_flag_readback_record/v1": "hermes_runtime", "rollback_query_log/v1": "rollback_verifier"}.items()}
_POST_CUTOVER_SIGN_ROLES = {f"smart_ads/{k}": v for k, v in {
    "stabilization_hour_bucket/v1": "monitoring_verifier", "stabilization_period_completion_record/v1": "stabilization_verifier", "cutover_execution_result/v1": "cutover_executor", "gate4_verification_record/v1": "gate4_verifier", "gate4_freshness_profile/v1": "gate4_policy_owner", "live_certification_head/v1": "certification_head_service",
    "live_certification_transition/v1": "certification_transition_authority", "live_certification_certificate/v1": "certification_transition_authority", "incident_rollback_result/v1": "rollback_executor", "incident_rollback_receipt/v1": "rollback_verifier", "consumer_deployment_readback/v1": "hermes_deployment_surface_verifier",
    "clock_attestation/v1": "clock", "capability_invalidation_transition/v1": "capability_registry_authority", "consumer_feature_flag_contract/v1": "consumer_routing_verifier", "migration_manifest/v1": "readiness_builder", "manifest_validation_record/v1": "readiness_validator",
    "readiness_attestation_payload/v1": "readiness_validator", "readiness_attestation/v1": "readiness_attestor", "deployment_config_execution_result/v1": "deployment_verifier", "workload_identity_execution_result/v1": "workload_identity_verifier",
    "legacy_seam_release/v1": "protected_release_verifier", "ibvi_ads_delegation_contract/v1": "consumer_routing_verifier", "certification_7b_record/v1": "certification_7b_record",
    "retention_root/v1": "retention_authority", "retention_root_set_head/v1": "retention_root_set_service", "retention_root_set_cas_receipt/v1": "retention_root_set_service", "retention_root_admission_result/v1": "retention_executor", "retention_root_admission_proof/v1": "retention_authority", "retention_release_result/v1": "retention_executor", "retention_release_proof/v1": "retention_authority",
}.items()}
_HISTORICAL_ROLE_ACTIONS = {f"smart_ads/{k}": v for k, v in {
    "key_authorization_registry/v1": ("trust_anchor", "registry_issue"), "gate2_authority_policy/v1": ("trust_anchor", "policy_issue"), "protected_merge_evidence/v1": ("trust_anchor", "merge_evidence_issue"), "gate2_approval_receipt/v1": ("gate2_approver", "gate2_approve"),
    "migration_run_context/v1": ("trust_anchor", "run_context_initialize"), "delivery_mode_decision_receipt/v1": ("gate2_approver", "delivery_mode_decide"), "legacy_step2_implementation_evidence/v1": ("trust_anchor", "legacy_step2_evidence_resolve"), "artifact_contract_inventory/v1": ("trust_anchor", "contract_inventory_issue"),
    "current_key_state/v1": ("trust_anchor", "current_key_state_issue"), "current_key_state_head/v1": ("trust_anchor", "current_key_state_head_issue"), "decomposition_manifest/v1": ("decomposition_owner", "decomposition_manifest_issue"), "decomposition_manifest_head/v1": ("decomposition_head_service", "decomposition_head_publish"),
    "sealed_sandbox_profile/v1": ("security_owner", "sealed_sandbox_profile_issue"), "wheel_build_provenance/v1": ("build_provenance_verifier", "wheel_build_provenance_issue"), "wheel_boundary_report/v1": ("build_boundary_verifier", "wheel_boundary_report_issue"), "mcp_rejection_matrix_report/v1": ("security_verifier", "mcp_rejection_matrix_report_issue"),
    "negative_security_test_report/v1": ("7a_verifier", "negative_security_test_report_issue"), "certification_7a_record/v1": ("independent_7a_verifier", "certification_7a_record_issue"), "gov1_convergence_record/v1": ("gov1_convergence_verifier", "gov1_convergence_record_issue"), "pipeboard_phase1_contract/v1": ("provider_port_policy_owner", "pipeboard_phase1_contract_issue"),
    "private_registry_snapshot/v1": ("registry_publisher", "private_registry_snapshot_issue"), "expected_resource_inventory/v1": ("private_registry_publisher", "expected_resource_inventory_issue"), "git_artifact_provenance/v1": ("git_provenance_verifier", "git_artifact_provenance_issue"),
}.items()}
_PIN_REGISTRY_ROLES = {"delivery_decision_owner": "gate2_approver"}
_PIN_ROLE_SCHEMAS = {"delivery_decision_owner": "smart_ads/delivery_mode_decision_receipt/v1", "registry_publisher": "smart_ads/private_registry_snapshot/v1"}
_PIN_ROLE_BY_SCHEMA = {v: k for k, v in _PIN_ROLE_SCHEMAS.items()}
_IMMUTABLE_KEY_FIELDS = ("public_key_base64", "public_key_sha256", "principal", "tenant", "role", "validity")
_LIFECYCLE_NEXT = {"active": frozenset({"active", "revoked", "expired"}), "revoked": frozenset({"revoked"}), "expired": frozenset({"expired"})}
_KEY_REGISTRY_DOMAIN = "SMART-ADS:KEY-REGISTRY:V1\n"
_POST_CUTOVER_SCHEMA_TS_FIELDS = {f"smart_ads/{k}": v for k, v in {
    "stabilization_hour_bucket/v1": ("evaluated_at_utc",), "stabilization_period_completion_record/v1": ("completed_at_utc",), "incident_rollback_result/v1": ("effective_legacy_path_transition_at_utc", "completed_at_utc"), "incident_rollback_receipt/v1": ("completed_at_utc",),
    "cutover_execution_result/v1": ("effective_cutover_at_utc",), "gate4_verification_record/v1": ("verified_at_utc",), "gate4_freshness_profile/v1": ("issued_at_utc",), "live_certification_head/v1": ("published_at_utc",),
    "live_certification_transition/v1": ("finalized_at_utc",), "live_certification_certificate/v1": ("certificate_issued_at_utc", "issued_at_utc"), "authorization_receipt/v1": ("issued_at_utc",), "authorization_reservation_record/v1": ("reserved_at_utc",),
    "execution_receipt/v1": ("executed_at_utc",), "authorization_consumption_record/v1": ("consumed_at_utc",), "effect_proof/v1": ("verified_at_utc",), "rollback_prestate_record/v1": ("recorded_at_utc",), "rollback_toggle_event/v1": ("toggled_at_utc",),
    "feature_flag_ack_record/v1": ("acked_at_utc",), "rollback_drain_record/v1": ("drained_at_utc",), "feature_flag_readback_record/v1": ("readback_at_utc",), "rollback_query_log/v1": ("log_captured_at_utc",), "consumer_deployment_readback/v1": ("captured_at_utc",),
    "clock_attestation/v1": ("now_utc", "issued_at_utc"), "capability_invalidation_transition/v1": ("transitioned_at_utc",), "migration_manifest/v1": ("generated_at_utc",), "manifest_validation_record/v1": ("validated_at_utc",),
    "readiness_attestation_payload/v1": ("finalized_at_utc",), "readiness_attestation/v1": ("attested_at_utc",), "deployment_config_execution_result/v1": ("verified_at_utc",), "retention_root/v1": ("created_at_utc",), "retention_root_set_head/v1": ("issued_at_utc",),
    "retention_root_set_cas_receipt/v1": ("committed_at_utc",), "retention_root_admission_result/v1": ("completed_at_utc",), "retention_release_result/v1": ("completed_at_utc",), "retention_root_admission_proof/v1": ("verified_at_utc",), "retention_release_proof/v1": ("verified_at_utc",),
}.items()}
_PRE_ACTIONS = ("cutover_execution", "readiness_attestation_sign", "deployment_config_apply", "workload_identity_provision")
_SA = "smart_ads/"
_COMMON_PIN_GRANTS = {
    "cutover_authorizer": ((_SA + "authorization_receipt/v1", "cutover_execution"),), "reservation_service": tuple((_SA + "authorization_reservation_record/v1", a) for a in _PRE_ACTIONS),
    "cutover_executor": ((_SA + "execution_receipt/v1", "cutover_execution"), (_SA + "cutover_execution_result/v1", "sign")), "consumption_ledger": tuple((_SA + "authorization_consumption_record/v1", a) for a in _PRE_ACTIONS),
    "readiness_builder": (*((_SA + "effect_proof/v1", a) for a in _PRE_ACTIONS), (_SA + "migration_manifest/v1", "sign")), "readiness_validator": ((_SA + "manifest_validation_record/v1", "sign"), (_SA + "readiness_attestation_payload/v1", "sign")),
    "readiness_authorizer": tuple((_SA + "authorization_receipt/v1", a) for a in _PRE_ACTIONS[1:]), "readiness_attestation_executor": ((_SA + "execution_receipt/v1", "readiness_attestation_sign"),),
    "readiness_attestor": ((_SA + "readiness_attestation/v1", "sign"),), "gate4_policy_owner": ((_SA + "gate4_freshness_profile/v1", "sign"),), "gate4_verifier": ((_SA + "gate4_verification_record/v1", "sign"),),
    "certification_head_service": ((_SA + "live_certification_head/v1", "sign"),), "certification_transition_authority": ((_SA + "live_certification_certificate/v1", "sign"), (_SA + "live_certification_transition/v1", "sign")),
    "monitoring_verifier": ((_SA + "stabilization_hour_bucket/v1", "sign"),), "protected_release_verifier": ((_SA + "legacy_seam_release/v1", "sign"),),
    "deployment_verifier": ((_SA + "execution_receipt/v1", "deployment_config_apply"), (_SA + "deployment_config_execution_result/v1", "sign")), "workload_identity_verifier": ((_SA + "execution_receipt/v1", "workload_identity_provision"), (_SA + "workload_identity_execution_result/v1", "sign")),
    "delivery_decision_owner": ((_SA + "delivery_mode_decision_receipt/v1", "delivery_mode_decide"),), "registry_publisher": ((_SA + "private_registry_snapshot/v1", "private_registry_snapshot_issue"),),
    "hermes_deployment_surface_verifier": ((_SA + "consumer_deployment_readback/v1", "sign"),), "consumer_routing_verifier": ((_SA + "consumer_feature_flag_contract/v1", "sign"), (_SA + "ibvi_ads_delegation_contract/v1", "sign")),
    "clock": ((_SA + "clock_attestation/v1", "sign"),),
    "candidate_execution": ((_SA + "execution_receipt/v1", "provider_call_7b_candidate"),), "reference_execution": ((_SA + "execution_receipt/v1", "provider_call_7b_reference"),), "certification_7b_record": ((_SA + "certification_7b_record/v1", "sign"),),
}
_INC_EXTRA = {
    "incident_rollback_authorizer": ((_SA + "authorization_receipt/v1", "incident_rollback"),), "reservation_service": (*_COMMON_PIN_GRANTS["reservation_service"], (_SA + "authorization_reservation_record/v1", "incident_rollback")),
    "consumption_ledger": (*_COMMON_PIN_GRANTS["consumption_ledger"], (_SA + "authorization_consumption_record/v1", "incident_rollback")), "readiness_builder": (*_COMMON_PIN_GRANTS["readiness_builder"], (_SA + "effect_proof/v1", "incident_rollback")),
    "rollback_executor": ((_SA + "execution_receipt/v1", "incident_rollback"), (_SA + "incident_rollback_result/v1", "sign")), "toggle_executor": ((_SA + "rollback_toggle_event/v1", "incident_rollback"),),
    "routing_runtime": ((_SA + "rollback_drain_record/v1", "incident_rollback"),), "hermes_runtime": ((_SA + "feature_flag_ack_record/v1", "incident_rollback"), (_SA + "feature_flag_readback_record/v1", "incident_rollback")),
    "rollback_verifier": ((_SA + "rollback_prestate_record/v1", "incident_rollback"), (_SA + "rollback_query_log/v1", "incident_rollback"), (_SA + "incident_rollback_receipt/v1", "sign")),
}
_STAB_PIN_GRANTS = {**_COMMON_PIN_GRANTS, "stabilization_verifier": ((_SA + "stabilization_period_completion_record/v1", "sign"),)}
_COMP_PIN_GRANTS = {**_STAB_PIN_GRANTS, **_INC_EXTRA, "retention_root_set_service": ((_SA + "retention_root_set_head/v1", "sign"), (_SA + "retention_root_set_cas_receipt/v1", "sign")), "retention_authority": ((_SA + "retention_root/v1", "sign"), (_SA + "authorization_receipt/v1", "retention_root_admission"), (_SA + "retention_root_admission_proof/v1", "sign")), "retention_executor": ((_SA + "execution_receipt/v1", "retention_root_admission"), (_SA + "retention_root_admission_result/v1", "sign")), "reservation_service": (*_INC_EXTRA["reservation_service"], (_SA + "authorization_reservation_record/v1", "retention_root_admission")), "consumption_ledger": (*_INC_EXTRA["consumption_ledger"], (_SA + "authorization_consumption_record/v1", "retention_root_admission")), "readiness_builder": (*_INC_EXTRA["readiness_builder"], (_SA + "effect_proof/v1", "retention_root_admission"))}
_INC_PIN_GRANTS = {**_COMMON_PIN_GRANTS, **_INC_EXTRA, "capability_registry_authority": ((_SA + "capability_invalidation_transition/v1", "sign"),)}
_PIN_GRANTS_BY_VERIFIED = {"stabilization_hour_bucket": _STAB_PIN_GRANTS, "stabilization_period_completion_record": _COMP_PIN_GRANTS, "incident_rollback_result": _INC_PIN_GRANTS, "incident_rollback_receipt": _INC_PIN_GRANTS}
_CUR_PIN_GRANTS = {("incident_rollback_receipt", "rollback_verifier"): ((_SA + "incident_rollback_receipt/v1", "sign"),)}
_CURRENT_AUTH_ROLES = {"stabilization_hour_bucket": frozenset({"monitoring_verifier", "clock"}), "stabilization_period_completion_record": frozenset({"stabilization_verifier", "retention_root_set_service", "retention_authority", "retention_executor", "clock"}), "incident_rollback_result": frozenset({*_INC_EXTRA, "capability_registry_authority", "clock"}), "incident_rollback_receipt": frozenset({"rollback_verifier", "clock"})}


def _post_cutover_expected_role_action(envelope: Mapping[str, Any]) -> tuple[str | None, str | None, str]:
    schema_id = envelope["$schema"]
    if schema_id in _PIN_ROLE_BY_SCHEMA:
        reg_role, exp_act = _HISTORICAL_ROLE_ACTIONS[schema_id]
        return _PIN_ROLE_BY_SCHEMA[schema_id], reg_role, exp_act
    if schema_id in _HISTORICAL_ROLE_ACTIONS:
        return None, *_HISTORICAL_ROLE_ACTIONS[schema_id]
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
        if role is not None: return role, role, action
        if type(action) is str and action in _UPSTREAM_EFFECT_ACTIONS: return None, None, action
        raise ClosedValidationError(f"verifier: disallowed schema/action ({schema_id!r}, {action!r})")
    if schema_id in _ALLOWED_P1_PREFIXES: return None, None, "sign"
    raise ClosedValidationError(f"verifier: disallowed schema/action ({schema_id!r}, 'sign')")

def _has_exact_action_grant(entry: Mapping[str, Any], schema_id: str, action: str) -> bool:
    allowed = entry.get("allowed_actions")
    return isinstance(allowed, list) and any(isinstance(i, Mapping) and i.get("schema") == schema_id and i.get("action") == action for i in allowed)

def _check_entry_role_action(entry: Mapping[str, Any], *, schema_id: str, expected_role: str, expected_action: str, label: str) -> None:
    if entry.get("role") != expected_role: raise ClosedValidationError(f"{label}: registry role {entry.get('role')!r} != {expected_role!r}")
    if not _has_exact_action_grant(entry, schema_id, expected_action): raise ClosedValidationError(f"{label}: registry signer lacks grant ({schema_id!r}, {expected_action!r})")

def _validate_registry_anchor(reg_doc: Mapping[str, Any]) -> None:
    if type(reg_doc.get("trust_anchor_id")) is not str or not reg_doc["trust_anchor_id"].strip() or type(reg_doc.get("epoch")) is not int or reg_doc["epoch"] < 1: raise ClosedValidationError("key_authorization_registry: invalid trust_anchor_id or epoch")
    ri = reg_doc.get("integrity")
    if not isinstance(ri, Mapping) or ri.get("key_registry_snapshot_locator") is not None or ri.get("content_digest") != p1_content_digest(reg_doc): raise ClosedValidationError("key_authorization_registry: expected valid anchor-signed integrity")
    validate_ed25519_key_id(ri.get("key_id"), field_name="registry.integrity.key_id")
    decode_strict_base64(ri.get("signature_base64"), field_name="registry.integrity.signature_base64", expected_len=64)

def _verify_registry_sig(reg_doc: Mapping[str, Any], raw32: bytes) -> None:
    sig64 = decode_strict_base64(reg_doc["integrity"]["signature_base64"], field_name="registry.integrity.signature_base64", expected_len=64)
    _verify_openssl_ed25519(raw32, p1_signing_message(reg_doc, _KEY_REGISTRY_DOMAIN), sig64, timeout=10)

def _extract_anchor_info(reg_doc: Mapping[str, Any]) -> tuple[bytes, Mapping[str, Any]] | None:
    entries, kid = reg_doc.get("entries"), reg_doc["integrity"]["key_id"]
    matches = [e for e in entries if isinstance(e, Mapping) and e.get("key_id") == kid] if isinstance(entries, list) else []
    if not matches:
        return None
    entry = matches[0]
    if entry.get("role") != "trust_anchor" or not _has_exact_action_grant(entry, _KEY_REGISTRY_SCHEMA, "registry_issue"):
        raise ClosedValidationError("key_authorization_registry: anchor entry must have trust_anchor role and registry_issue grant")
    raw32 = _validate_registry_entry(entry, key_id=kid, schema_id=_KEY_REGISTRY_SCHEMA, env_ts_us=parse_timestamp_utc_micros(reg_doc["issued_at_utc"], field_name="registry.issued_at_utc", allow_whole_seconds=True))
    _verify_registry_sig(reg_doc, raw32)
    return raw32, entry["validity"]


def _verify_registry_lineage_pair(older: Mapping[str, Any], newer: Mapping[str, Any]) -> None:
    if older["epoch"] + 1 != newer["epoch"] or parse_timestamp_utc_micros(older["issued_at_utc"], field_name="older.issued_at_utc", allow_whole_seconds=True) > parse_timestamp_utc_micros(newer["issued_at_utc"], field_name="newer.issued_at_utc", allow_whole_seconds=True):
        raise ClosedValidationError("key_authorization_registry: lineage epochs must be consecutive without timestamp regression")
    old_e, new_e = older.get("entries"), newer.get("entries")
    if not isinstance(old_e, list) or not isinstance(new_e, list):
        raise ClosedValidationError("key_authorization_registry: lineage requires entries lists")
    by_old = {e["key_id"]: e for e in old_e if isinstance(e, Mapping) and type(e.get("key_id")) is str}
    by_new = {e["key_id"]: e for e in new_e if isinstance(e, Mapping) and type(e.get("key_id")) is str}
    if len(by_old) != len(old_e) or len(by_new) != len(new_e): raise ClosedValidationError("key_authorization_registry: duplicate key_id in registry lineage")
    for kid, oe in by_old.items():
        if kid not in by_new: raise ClosedValidationError(f"key_authorization_registry: lineage dropped historical key {kid!r}")
        ne = by_new[kid]
        if any(ne.get(f) != oe.get(f) for f in _IMMUTABLE_KEY_FIELDS) or ne.get("lifecycle_state") not in _LIFECYCLE_NEXT.get(str(oe.get("lifecycle_state")), ()):
            raise ClosedValidationError(f"key_authorization_registry: lineage mutated identity or lifecycle of {kid!r}")

class _EnumerableReadOnlyStore(ReadOnlyGuardStore):
    """Read-only verifying store exposing CAS object enumeration and registry read checks."""
    def iter_object_refs(self) -> tuple[str, ...]: return self._inner.iter_object_refs()
    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        doc = super().get_json_artifact(locator)
        if locator.artifact_type == _KEY_REGISTRY_SCHEMA and isinstance(self._verifier, _RegistryPinnedVerifier): self._verifier.verify_registry_read(locator=locator, store=self)
        return doc
def _verify_signed_key_node(obj: Mapping[str, Any], keys: frozenset[str], sid: str, dom: str, act: str, reg: Mapping[str, Any], reg_loc: ArtifactLocator, anchor: tuple[str, str, bytes, Mapping[str, Any]]) -> None:
    aid, akid, araw, _ = anchor
    if not isinstance(obj, Mapping) or set(obj.keys()) != keys or obj.get("$schema") != sid or obj.get("trust_anchor_id") != aid: raise ClosedValidationError(f"{sid}: invalid structure or trust_anchor_id")
    integ = P1Integrity.from_dict(obj.get("integrity"), require_signed=True)
    if integ.content_digest != p1_content_digest(obj) or canonicalize_jcs(integ.key_registry_snapshot_locator.to_dict()) != canonicalize_jcs(reg_loc.to_dict()): raise ClosedValidationError(f"{sid}: integrity digest or registry locator mismatch")
    if integ.key_id != akid: raise ClosedValidationError(f"{sid}: signer key_id != pinned trust anchor")
    ts_us, until_us = parse_timestamp_utc_micros(obj["issued_at_utc"], field_name=f"{sid}.issued_at_utc", allow_whole_seconds=True), parse_timestamp_utc_micros(obj["valid_until_utc"], field_name=f"{sid}.valid_until_utc", allow_whole_seconds=True)
    if ts_us >= until_us or type(obj["maximum_age_seconds"]) is not int or obj["maximum_age_seconds"] < 1: raise ClosedValidationError(f"{sid}: invalid validity window or maximum_age_seconds")
    _check_registry_issued_before_envelope(reg, ts_us); entry = _select_registry_entry(reg, key_id=akid)
    _check_entry_role_action(entry, schema_id=sid, expected_role="trust_anchor", expected_action=act, label=sid)
    if _validate_registry_entry(entry, key_id=akid, schema_id=sid, env_ts_us=ts_us) != araw: raise ClosedValidationError(f"{sid}: signer public key != pinned trust anchor")
    _verify_openssl_ed25519(araw, p1_signing_message(obj, dom), decode_strict_base64(integ.signature_base64, field_name="sig", expected_len=64), timeout=10)
def _raw_verified_doc(raw_store: CellObjectStorePort, loc: ArtifactLocator) -> dict[str, Any]:
    doc = raw_store.get_json_artifact(loc)
    if not isinstance(doc, Mapping) or doc.get("$schema") != loc.artifact_type or ArtifactLocator.for_canonical_bytes(loc.artifact_type, canonicalize_jcs(doc)) != loc: raise ClosedValidationError(f"{loc.artifact_type}: Layer-3 digest or $schema mismatch")
    return dict(doc)
def _load_anchor_verified_reg(raw_store: CellObjectStorePort, r_loc: ArtifactLocator, anchor: tuple[str, str, bytes, Mapping[str, Any]]) -> tuple[str, dict[str, Any], int]:
    aid, akid, araw, aval = anchor; h_reg = _raw_verified_doc(raw_store, r_loc); _validate_registry_anchor(h_reg)
    if h_reg["trust_anchor_id"] != aid or h_reg["integrity"]["key_id"] != akid: raise ClosedValidationError("key_authorization_registry: historical snapshot signed by foreign trust anchor")
    _verify_registry_sig(h_reg, araw); reg_ts = parse_timestamp_utc_micros(h_reg["issued_at_utc"], field_name="hist.issued_at_utc", allow_whole_seconds=True); _validate_entry_validity(aval, env_ts_us=reg_ts)
    return r_loc.content_digest, h_reg, reg_ts

def _load_key_state_node(store: CellObjectStorePort, head_loc: ArtifactLocator, anchor: tuple[str, str, bytes, Mapping[str, Any]]) -> tuple[dict[str, Any], dict[str, Any], str, dict[str, Any], int]:
    raw_store = store._inner if isinstance(store, ReadOnlyGuardStore) else store
    head = _raw_verified_doc(raw_store, head_loc)
    s_loc = ArtifactLocator.from_dict(head.get("current_state_locator"), expected_type=_KEY_STATE_SCHEMA)
    if type(head.get("epoch")) is not int or head["epoch"] < 1 or s_loc.content_digest != head.get("current_state_digest"):
        raise ClosedValidationError("current_key_state_head: invalid epoch or current_state reference")
    state = _raw_verified_doc(raw_store, s_loc)
    r_loc = ArtifactLocator.from_dict(state.get("registry_locator"), expected_type=_KEY_REGISTRY_SCHEMA)
    if type(state.get("epoch")) is not int or state.get("epoch") != head["epoch"] or state.get("cell_id") != head.get("cell_id") or state.get("issued_at_utc") != head.get("issued_at_utc"):
        raise ClosedValidationError("current_key_state: mismatch with head")
    r_dig, h_reg, reg_ts = _load_anchor_verified_reg(raw_store, r_loc, anchor)
    exp_ks = [{"key_id": e["key_id"], "public_key_sha256": e["public_key_sha256"], "lifecycle_state": e["lifecycle_state"]} for e in h_reg.get("entries", []) if isinstance(e, Mapping)]
    if canonicalize_jcs(state.get("key_states")) != canonicalize_jcs(exp_ks):
        raise ClosedValidationError("current_key_state: key_states != registry entries")
    _verify_signed_key_node(head, _KEY_HEAD_KEYS, _KEY_STATE_HEAD_SCHEMA, _KEY_HEAD_DOMAIN, "current_key_state_head_issue", h_reg, r_loc, anchor)
    _verify_signed_key_node(state, _KEY_STATE_KEYS, _KEY_STATE_SCHEMA, _KEY_STATE_DOMAIN, "current_key_state_issue", h_reg, r_loc, anchor)
    return head, state, r_dig, h_reg, reg_ts

def _merge_pre_head_regs(raw_store: CellObjectStorePort, head_regs: list[tuple[str, dict[str, Any], int]], anchor: tuple[str, str, bytes, Mapping[str, Any]], pre_head_digests: tuple[str, ...]) -> tuple[list[tuple[str, dict[str, Any], int]], dict[str, int]]:
    h1_ep = head_regs[0][1]["epoch"]
    if len(pre_head_digests) != h1_ep - 1:
        raise ClosedValidationError("current_key_state_head: pre-head registry count mismatch")
    by_ep = {ep: _load_anchor_verified_reg(raw_store, ArtifactLocator.from_digest(_KEY_REGISTRY_SCHEMA, d), anchor) for ep, d in enumerate(pre_head_digests, start=1)}
    if any(reg["epoch"] != ep for ep, (_, reg, _) in by_ep.items()):
        raise ClosedValidationError("key_authorization_registry: pre-head epoch mismatch")
    for tup in head_regs:
        ep = tup[1]["epoch"]
        if ep in by_ep and by_ep[ep][0] != tup[0]:
            raise ClosedValidationError("key_authorization_registry: same-epoch fork")
        by_ep[ep] = tup
    tip_ep = head_regs[-1][1]["epoch"]
    if len(by_ep) != tip_ep or set(by_ep) != set(range(1, tip_ep + 1)):
        raise ClosedValidationError("key_authorization_registry: non-contiguous epoch sequence")
    ordered = [by_ep[ep] for ep in range(1, tip_ep + 1)]
    for (_, ro, _), (_, rn, _) in zip(ordered, ordered[1:]):
        _verify_registry_lineage_pair(ro, rn)
    return ordered, {d: i for i, (d, _, _) in enumerate(ordered)}

def _load_key_state_lineage(store: CellObjectStorePort, head_digest: str, pinned_digest: str, anchor: tuple[str, str, bytes, Mapping[str, Any]], pre_head_digests: tuple[str, ...] = ()) -> tuple[list[tuple[str, dict[str, Any], int]], dict[str, int]]:
    cur, seen, newer, head_regs = ArtifactLocator.from_digest(_KEY_STATE_HEAD_SCHEMA, head_digest), set(), None, []
    raw_store = store._inner if isinstance(store, ReadOnlyGuardStore) else store
    for _ in range(256):
        if cur.content_digest in seen: raise ClosedValidationError("current_key_state_head: cycle in predecessor chain")
        seen.add(cur.content_digest)
        head, state, r_dig, h_reg, reg_ts = _load_key_state_node(store, cur, anchor)
        if newer is None and r_dig != pinned_digest: raise ClosedValidationError("current_key_state_head: tip registry != pinned key_registry_snapshot_digest")
        if newer is not None:
            nh, ns, nr = newer
            if head["cell_id"] != nh["cell_id"] or head["epoch"] + 1 != nh["epoch"] or parse_timestamp_utc_micros(head["issued_at_utc"], field_name="h.iss", allow_whole_seconds=True) > parse_timestamp_utc_micros(nh["issued_at_utc"], field_name="nh.iss", allow_whole_seconds=True) or canonicalize_jcs(ns["predecessor_state_locator"]) != canonicalize_jcs(head["current_state_locator"]) or h_reg["epoch"] > nr["epoch"] or (h_reg["epoch"] == nr["epoch"] and canonicalize_jcs(h_reg) != canonicalize_jcs(nr)):
                raise ClosedValidationError("current_key_state_head: broken lineage continuity")
        head_regs.append((r_dig, h_reg, reg_ts))
        if head["epoch"] == 1:
            if head["predecessor_head_locator"] is not None or head["predecessor_head_digest"] is not None or state["predecessor_state_locator"] is not None: raise ClosedValidationError("current_key_state_head: non-null genesis predecessor")
            head_regs.reverse()
            return _merge_pre_head_regs(raw_store, head_regs, anchor, pre_head_digests)
        cur = ArtifactLocator.from_dict(head.get("predecessor_head_locator"), expected_type=_KEY_STATE_HEAD_SCHEMA)
        if cur.content_digest != head.get("predecessor_head_digest"): raise ClosedValidationError("current_key_state_head: predecessor_head_digest mismatch")
        newer = (head, state, h_reg)
    raise ClosedValidationError("current_key_state_head: predecessor chain exceeds max depth")

def _requires_pinned_epoch(schema_id: str, envelope: Mapping[str, Any], verified_name: str | None, tip_ret_head_digest: str | None = None) -> bool:
    if verified_name == "stabilization_hour_bucket":
        return schema_id == "smart_ads/stabilization_hour_bucket/v1"
    if verified_name == "stabilization_period_completion_record":
        return schema_id == "smart_ads/stabilization_period_completion_record/v1" or (schema_id == "smart_ads/retention_root_set_head/v1" and tip_ret_head_digest is not None and f"sha256:{hashlib.sha256(canonicalize_jcs(envelope)).hexdigest()}" == tip_ret_head_digest)
    if verified_name == "incident_rollback_result":
        return schema_id in {"smart_ads/incident_rollback_result/v1", "smart_ads/capability_invalidation_transition/v1"} or envelope.get("action") == "incident_rollback" or envelope.get("rollback_mode") == "incident_rollback"
    if verified_name == "incident_rollback_receipt":
        return schema_id == "smart_ads/incident_rollback_receipt/v1"
    return False

def _find_reg_entry(reg_doc: Mapping[str, Any], key_id: str) -> Mapping[str, Any] | None:
    ms = [e for e in (reg_doc.get("entries") or ()) if isinstance(e, Mapping) and e.get("key_id") == key_id]
    if len(ms) > 1:
        raise ClosedValidationError(f"key_authorization_registry: duplicate entry for {key_id!r}")
    return ms[0] if ms else None

class _RegistryPinnedVerifier(P1SignatureVerifierPort):
    """Multi-key trust anchor: pins key-state predecessor lineage, active epoch intervals, role/action grants, and timestamps."""

    def __init__(self, inner: P1SignatureVerifierPort, pinned_digest: str | None, *, expected_pins: Mapping[str, str] | None = None, required_grants: Mapping[str, tuple[tuple[str, str], ...]] | None = None, head_digest: str | None = None, verified_name: str | None = None, pre_head_digests: tuple[str, ...] = (), tip_ret_head_digest: str | None = None) -> None:
        if inner is None:
            raise ClosedValidationError("registry-pinned verifier: inner verifier required")
        for val, lbl in ((pinned_digest, "key_registry_snapshot_digest"), (head_digest, "current_key_state_head_digest")):
            if val is not None:
                validate_sha256_prefixed(val, field_name=lbl)
        self._inner, self._pinned, self._head_digest, self._verified_name, self._pre_heads, self._tip_ret_head_digest = inner, pinned_digest, head_digest, verified_name, tuple(pre_head_digests), tip_ret_head_digest
        self._pins, self._grants = dict(expected_pins or {}), dict(required_grants or {})
        self._pinned_reg: dict[str, Any] | None = None
        self._lineage_regs: list[tuple[str, dict[str, Any], int]] = []
        self._lineage_index: dict[str, int] = {}
        self._reg_cache, self._reconciled_regs, self._verified_cache, self._auth_hist_keys = {}, set(), set(), set()

    def _reconcile_registry_pins(self, reg_doc: Mapping[str, Any], reg_digest: str) -> None:
        if reg_digest in self._reconciled_regs: return
        cur_roles, regs = _CURRENT_AUTH_ROLES.get(self._verified_name, ()), (self._lineage_regs if (self._pinned is not None and self._lineage_regs) else [("", reg_doc, 0)])
        for role_name, key_id in self._pins.items():
            entry, exp_reg_role, grants = _select_registry_entry(reg_doc, key_id=key_id), _PIN_REGISTRY_ROLES.get(role_name, role_name), self._grants.get(role_name, ())
            if entry.get("role") != exp_reg_role: raise ClosedValidationError(f"role_key_ids[{role_name!r}]: key registry role {entry.get('role')!r} != {exp_reg_role!r}")
            if role_name in cur_roles or (self._pinned is not None and len(regs) <= 1):
                if entry.get("lifecycle_state") != "active": raise ClosedValidationError(f"role_key_ids[{role_name!r}]: key registry role {entry.get('role')!r} != {exp_reg_role!r}")
                cur_g = _CUR_PIN_GRANTS.get((self._verified_name, role_name), grants) if (self._pinned is not None and len(regs) > 1) else grants
                for sid, act in cur_g:
                    if not _has_exact_action_grant(entry, sid, act): raise ClosedValidationError(f"role_key_ids[{role_name!r}]: key lacks required grant ({sid!r}, {act!r})")
                for sid, act in grants:
                    if (sid, act) not in cur_g and not any(e.get("lifecycle_state") == "active" and e.get("role") == exp_reg_role and _has_exact_action_grant(e, sid, act) for _, er, _ in regs for e in (er.get("entries") or ()) if isinstance(e, Mapping)):
                        raise ClosedValidationError(f"role_key_ids[{role_name!r}]: lineage lacks active historical grant ({sid!r}, {act!r})")
            elif self._pinned is not None and not any((ep_e := _find_reg_entry(er, key_id)) is not None and ep_e.get("lifecycle_state") == "active" and ep_e.get("role") == exp_reg_role and all(_has_exact_action_grant(ep_e, s, a) for s, a in grants) for _, er, _ in regs):
                raise ClosedValidationError(f"role_key_ids[{role_name!r}]: key lacks active grant in authenticated lineage")
        self._reconciled_regs.add(reg_digest)

    def _can_use_historical_role_key(self, integ: P1Integrity | None, role: str) -> bool:
        if self._pinned is None or len(self._lineage_regs) <= 1 or integ is None or integ.key_registry_snapshot_locator is None: return False
        rd = integ.key_registry_snapshot_locator.content_digest
        if rd not in self._lineage_index or rd == self._pinned: return False
        e = _find_reg_entry(self._lineage_regs[self._lineage_index[rd]][1], integ.key_id)
        return e is not None and e.get("lifecycle_state") == "active" and e.get("role") == _PIN_REGISTRY_ROLES.get(role, role) and all(k != integ.key_id for r, k in self._pins.items() if r != role)

    def is_authenticated_historical_role_key(self, integ: P1Integrity | None, role: str) -> bool:
        return integ is not None and integ.key_registry_snapshot_locator is not None and (role, integ.key_id, integ.content_digest, integ.key_registry_snapshot_locator.content_digest) in self._auth_hist_keys

    def _ensure_pinned_loaded(self, store: CellObjectStorePort) -> dict[str, Any]:
        if self._pinned_reg is not None: return self._pinned_reg
        store = store._inner if isinstance(store, ReadOnlyGuardStore) else store
        if not store.has_object(f"cell-object:{self._pinned}"): raise ClosedValidationError("verifier: key registry snapshot digest does not match the pinned digest")
        reg_doc = dict(_load_verified_registry(store, ArtifactLocator.from_digest(_KEY_REGISTRY_SCHEMA, str(self._pinned))))
        _validate_registry_anchor(reg_doc)
        if (anchor_info := _extract_anchor_info(reg_doc)) is None: raise ClosedValidationError("verifier: key registry anchor info missing")
        if self._head_digest is None:
            self._lineage_regs, self._lineage_index = [(str(self._pinned), reg_doc, parse_timestamp_utc_micros(reg_doc["issued_at_utc"], field_name="pinned.issued_at_utc", allow_whole_seconds=True))], {str(self._pinned): 0}
        else:
            self._lineage_regs, self._lineage_index = _load_key_state_lineage(store, self._head_digest, str(self._pinned), (reg_doc["trust_anchor_id"], reg_doc["integrity"]["key_id"], anchor_info[0], anchor_info[1]), self._pre_heads)
        self._reconcile_registry_pins(reg_doc, str(self._pinned))
        self._pinned_reg = reg_doc
        return reg_doc

    def verify_registry_read(self, *, locator: ArtifactLocator, store: CellObjectStorePort) -> None:
        if self._pinned is not None:
            self._ensure_pinned_loaded(store)
            if locator.content_digest not in self._lineage_index:
                raise ClosedValidationError("key_authorization_registry: snapshot not in authenticated key-state predecessor lineage")

    def _resolve_envelope_registry(self, store: CellObjectStorePort, reg_loc: ArtifactLocator, schema_id: str, envelope: Mapping[str, Any], ro_cached: bool) -> tuple[dict[str, Any], int | None]:
        if self._pinned is None:
            reg_doc = self._reg_cache.get(reg_loc.content_digest) if ro_cached else None
            if reg_doc is None:
                reg_doc = dict(_load_verified_registry(store, reg_loc))
                _validate_registry_anchor(reg_doc)
                if ro_cached: self._reg_cache[reg_loc.content_digest] = reg_doc
            self._reconcile_registry_pins(reg_doc, reg_loc.content_digest)
            return reg_doc, None
        self._ensure_pinned_loaded(store)
        if _requires_pinned_epoch(schema_id, envelope, self._verified_name, self._tip_ret_head_digest) and reg_loc.content_digest != self._pinned: raise ClosedValidationError(f"key_authorization_registry: {schema_id} must use pinned epoch")
        if reg_loc.content_digest not in self._lineage_index:
            cand = _load_verified_registry(store._inner if isinstance(store, ReadOnlyGuardStore) else store, reg_loc)
            _validate_registry_anchor(cand)
            if cand["trust_anchor_id"] != self._pinned_reg["trust_anchor_id"] or cand["integrity"]["key_id"] != self._pinned_reg["integrity"]["key_id"]: raise ClosedValidationError("key_authorization_registry: historical snapshot signed by foreign trust anchor")
            raise ClosedValidationError("key_authorization_registry: snapshot not in authenticated key-state predecessor lineage")
        idx = self._lineage_index[reg_loc.content_digest]
        return self._lineage_regs[idx][1], (self._lineage_regs[idx + 1][2] if idx + 1 < len(self._lineage_regs) else None)

    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
        if not isinstance(envelope, Mapping) or type(envelope.get("$schema")) is not str or type(domain_prefix) is not str: raise ClosedValidationError("verifier: expected envelope Mapping with $schema and str domain_prefix")
        integ, sch = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True), envelope["$schema"]
        reg_loc, ro_cached = integ.key_registry_snapshot_locator, isinstance(store, ReadOnlyGuardStore)
        cache_key = (hashlib.sha256(canonicalize_jcs(envelope)).hexdigest(), domain_prefix, reg_loc.content_digest)
        if ro_cached and cache_key in self._verified_cache: return
        reg_doc, next_iss_us = self._resolve_envelope_registry(store, reg_loc, sch, envelope, ro_cached)
        pin_role, reg_role, exp_action = _post_cutover_expected_role_action(envelope)
        ts_list = _post_cutover_envelope_ts_us(envelope)
        if pin_role is not None and pin_role in self._pins and integ.key_id != self._pins[pin_role] and (_requires_pinned_epoch(sch, envelope, self._verified_name, self._tip_ret_head_digest) or not ts_list or not self._can_use_historical_role_key(integ, pin_role)):
            raise ClosedValidationError(f"role_key_ids[{pin_role!r}]: signer {integ.key_id!r} != pinned {self._pins[pin_role]!r}")
        entry = _select_registry_entry(reg_doc, key_id=integ.key_id)
        if reg_role is not None: _check_entry_role_action(entry, schema_id=sch, expected_role=reg_role, expected_action=exp_action, label=f"role_key_ids[{pin_role or reg_role!r}]")
        elif not _has_exact_action_grant(entry, sch, exp_action): raise ClosedValidationError(f"verifier: registry signer lacks grant ({sch!r}, {exp_action!r})")
        if not ts_list:
            raw32 = _validate_registry_entry(entry, key_id=integ.key_id, schema_id=sch, env_ts_us=None)
            if self._pinned_reg is not None and reg_loc.content_digest != self._pinned:
                cur_e = _select_registry_entry(self._pinned_reg, key_id=integ.key_id)
                if reg_role is not None: _check_entry_role_action(cur_e, schema_id=sch, expected_role=reg_role, expected_action=exp_action, label=f"role_key_ids[{pin_role or reg_role!r}]")
                elif not _has_exact_action_grant(cur_e, sch, exp_action): raise ClosedValidationError(f"verifier: registry signer lacks grant ({sch!r}, {exp_action!r})")
                if _validate_registry_entry(cur_e, key_id=integ.key_id, schema_id=sch, env_ts_us=None) != raw32: raise ClosedValidationError("verifier: pinned registry pubkey mismatch")
        for ts_us in ts_list:
            _check_registry_issued_before_envelope(reg_doc, ts_us)
            raw32 = _validate_registry_entry(entry, key_id=integ.key_id, schema_id=sch, env_ts_us=ts_us)
            if next_iss_us is not None and ts_us >= next_iss_us: raise ClosedValidationError("verifier: envelope timestamp postdates successor registry epoch issuance")
        self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
        if pin_role is not None and ts_list and self._pinned is not None and reg_loc.content_digest != self._pinned:
            self._auth_hist_keys.add((pin_role, integ.key_id, integ.content_digest, reg_loc.content_digest))
        elif sch == "smart_ads/native_request_projection/v1" and not ts_list and self._pinned_reg is not None and reg_loc.content_digest != self._pinned and (np_r := entry.get("role")) in ("candidate_execution", "reference_execution") and _select_registry_entry(self._pinned_reg, key_id=integ.key_id).get("role") == np_r and all(k != integ.key_id for r, k in self._pins.items() if r != np_r):
            self._auth_hist_keys.add((np_r, integ.key_id, integ.content_digest, reg_loc.content_digest))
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
        if sid == _POST_CUTOVER_LOCATOR_SCHEMA: return _parse_locator(value)
        if sid == ClockAttestation.SCHEMA: return ClockAttestation.from_dict(value, require_signed=require_signed)
        return {k: _post_cutover_coerce_value(v, require_signed=require_signed) for k, v in value.items()}
    return tuple(_post_cutover_coerce_value(v, require_signed=require_signed) for v in value) if isinstance(value, list) else value

def _post_cutover_split_params(raw: Mapping[str, Any]) -> tuple[dict[str, Any], str | None, str | None, tuple[str, ...], bool]:
    params, digest, head_digest, raw_pre, cli_unpinned = dict(raw), dict(raw).get(_POST_CUTOVER_CLI_DIGEST), dict(raw).get(_POST_CUTOVER_CLI_HEAD), dict(raw).get(_POST_CUTOVER_CLI_PRE_HEADS), dict(raw).get(_POST_CUTOVER_CLI_UNPINNED, False)
    for k in (_POST_CUTOVER_CLI_DIGEST, _POST_CUTOVER_CLI_HEAD, _POST_CUTOVER_CLI_PRE_HEADS, _POST_CUTOVER_CLI_UNPINNED):
        params.pop(k, None)
    if type(cli_unpinned) is not bool or (raw_pre is not None and not isinstance(raw_pre, list)):
        raise ClosedValidationError(f"{_POST_CUTOVER_CLI_UNPINNED} / pre_heads: invalid CLI param type")
    pre_heads = tuple(raw_pre or ())
    if cli_unpinned and (digest is not None or head_digest is not None or pre_heads):
        raise ClosedValidationError("_cli_allow_unpinned: contradicts pinned registry/head digest")
    if pre_heads and head_digest is None:
        raise ClosedValidationError("pre_head_registry_digests: requires current_key_state_head_digest")
    for val, lbl in ((digest, _POST_CUTOVER_CLI_DIGEST), (head_digest, _POST_CUTOVER_CLI_HEAD), *((p, _POST_CUTOVER_CLI_PRE_HEADS) for p in pre_heads)):
        if val is not None:
            validate_sha256_prefixed(val, field_name=lbl)
    if clash := sorted(k for k in params if k in _POST_CUTOVER_INJECTED_NAMES):
        raise ClosedValidationError(f"params: worker-injected names forbidden: {clash}")
    if owned := sorted(k for k in params if k.startswith("_cli_") or k == "allow_unpinned"):
        raise ClosedValidationError(f"params: CLI-owned names forbidden (use CLI flags): {owned}")
    return params, digest, head_digest, pre_heads, cli_unpinned

def _post_cutover_extract_pins(params: Mapping[str, Any]) -> dict[str, str]:
    pins: dict[str, str] = {}
    for mk in ("role_key_ids", "incident_role_key_ids", "retention_role_key_ids", "cert_7b_role_key_ids"):
        if isinstance((m := params.get(mk)), Mapping):
            pins.update({rk: kv for rk, kv in m.items() if type(rk) is str and type(kv) is str})
    for pname, rname in (("expected_clock_key_id", "clock"), ("expected_capability_registry_key_id", "capability_registry_authority")):
        if type(val := params.get(pname)) is str and rname not in pins:
            pins[rname] = val
    return pins

def _post_cutover_trust(ctx: Mapping[str, Any], digest: str | None, head_digest: str | None, pre_heads: tuple[str, ...], allow_unpinned: bool, *, expected_pins: Mapping[str, str], required_grants: Mapping[str, tuple[tuple[str, str], ...]], verified_name: str, tip_ret_head_digest: str | None = None) -> dict[str, Any]:
    if not ctx["require_signed"]:
        if digest is not None or head_digest is not None or pre_heads:
            raise ClosedValidationError("key_registry_snapshot_digest: contradicts unsigned mode (digest would be ignored)")
        return {"verifier": ctx["verifier"], "pinned": False}
    if digest is None and not allow_unpinned:
        raise ClosedValidationError("key_registry_snapshot_digest: required when signed (or pass allow_unpinned)")
    return {"verifier": _RegistryPinnedVerifier(ctx["verifier"], digest, expected_pins=expected_pins, required_grants=required_grants, head_digest=head_digest, verified_name=verified_name, pre_head_digests=pre_heads, tip_ret_head_digest=tip_ret_head_digest), "pinned": digest is not None}

def _coerce_id_pin(val: object, *, name: str) -> Any:
    if val is None: return None
    specs = {"expected_gate4_verifier_identity": (ExpectedGate4VerifierIdentity, {"verifier_build_digest", "verifier_profile_digest"}), "expected_validator_identity": (ExpectedValidatorIdentity, {"binary_digest", "build_digest", "source_digest", "profile_inventory_digest"})}
    cls, keys = specs[name]
    if not isinstance(val, Mapping) or set(val) != keys: raise ClosedValidationError(f"{name}: expected object with exact keys {sorted(keys)!r}")
    return cls(**val)

def _post_cutover_bind_kwargs(fn: Callable[..., Any], params: Mapping[str, Any], bound: Mapping[str, Any]) -> dict[str, Any]:
    bindable = [(n, p) for n, p in inspect.signature(fn).parameters.items() if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]
    known = {n for n, _ in bindable if n not in _POST_CUTOVER_INJECTED_NAMES and n != "allow_unpinned"}
    if unknown := sorted(k for k in params if k not in known):
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    special = {"allow_unpinned": bound["allow_unpinned"], "require_signed": bound["require_signed"], "store": bound["ro_store"], "signature_verifier": bound["verifier"], "routing_analyzer": Cpython312AstConsumerRoutingAnalyzer()}
    kwargs: dict[str, Any] = {}
    for name, param in bindable:
        if name in special:
            kwargs[name] = special[name]
        elif name in params:
            kwargs[name] = _coerce_id_pin(params[name], name=name) if name in ("expected_gate4_verifier_identity", "expected_validator_identity") else _post_cutover_coerce_value(params[name], require_signed=bound["require_signed"])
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
    params, digest, head_digest, pre_heads, allow_unpinned = _post_cutover_split_params(ctx["params"])
    rh = params.get("retention_root_set_head_locator")
    tip_rh = rh.get("content_digest") if isinstance(rh, Mapping) and type(rh.get("content_digest")) is str else None
    trust = _post_cutover_trust(ctx, digest, head_digest, pre_heads, allow_unpinned, expected_pins=_post_cutover_extract_pins(params), required_grants=_PIN_GRANTS_BY_VERIFIED[name], verified_name=name, tip_ret_head_digest=tip_rh)
    require_signed = ctx["require_signed"]
    ro_store = _EnumerableReadOnlyStore(ctx["store"], verifier=trust["verifier"], require_signed=require_signed)
    bound = {"ro_store": ro_store, "verifier": trust["verifier"], "require_signed": require_signed, "allow_unpinned": allow_unpinned}
    result = fn(**_post_cutover_bind_kwargs(fn, params, bound))
    return {"status": "PASS" if (require_signed and trust["pinned"] and not allow_unpinned) else "UNANCHORED_DIAGNOSTIC", "verified": name, "require_signed": require_signed, "registry_pinned": trust["pinned"], "roles_and_identities_pinned": bool(require_signed and not allow_unpinned and getattr(result, "role_keys_pinned", False)), "pinned_registry_digest": digest if trust["pinned"] else None, "allow_unpinned": allow_unpinned, "result": _post_cutover_jsonable(result), "smart_ads_file": str(Path(smart_ads.__file__).resolve())}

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

'''

_POST_CUTOVER_MAIN_SOURCE: Final[str] = r'''def _op_verify_stabilization_hour_bucket(ctx: Mapping[str, Any]) -> dict[str, Any]:
    if ctx["params"].get("require_healthy") is False:
        raise ClosedValidationError("verify_stabilization_hour_bucket: CLI requires require_healthy=True")
    return _post_cutover_run_verifier(verify_stabilization_hour_bucket, "stabilization_hour_bucket", ctx)

_ACTION_GRANTS = {"verify_stabilization_hour_bucket": _op_verify_stabilization_hour_bucket, "verify_stabilization_period_completion": lambda c: _post_cutover_run_verifier(verify_stabilization_period_completion, "stabilization_period_completion_record", c), "verify_incident_rollback_result": lambda c: _post_cutover_run_verifier(verify_incident_rollback_result, "incident_rollback_result", c), "verify_incident_rollback_receipt": lambda c: _post_cutover_run_verifier(verify_incident_rollback_receipt, "incident_rollback_receipt", c)}
POST_CUTOVER_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(_ACTION_GRANTS)
if __name__ == "__main__": raise SystemExit(_run_post_cutover_worker_main(POST_CUTOVER_ACTION_HANDLERS))
'''

WORKER_POST_CUTOVER_OPS_SOURCE: Final[str] = WORKER_POST_CUTOVER_LIB_SOURCE + _POST_CUTOVER_MAIN_SOURCE
