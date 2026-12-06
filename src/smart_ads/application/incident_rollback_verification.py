"""Store-backed post-cutover incident-rollback result and receipt verifiers (S16 Wave 2B; ADR-0001 §§11.3, 12.3, 12.7)."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Final
from smart_ads.application.consumer_verification import authenticate_s16_bound_clock
from smart_ads.application.gate4_cutover_verification import ExpectedGate4VerifierIdentity
from smart_ads.application.non_pr4_effect_verification import check_no_timely_recertification, resolve_and_verify_active_cert_head, verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _ts_us
from smart_ads.application.readiness_attestation_verification import (chain_record, check_s16_readback_parity, outer_clock_bounds, resolve_cutover_certified_driver, verify_disqualifying_collection_result, verify_manifest_deployment_config_slot, verify_s16_readback_evidence)
from smart_ads.application.readiness_manifest_slots import require_exact_predecessors
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity
from smart_ads.application.rollback_drill_checks import BoundClock, US_PER_MS, authenticate_bound_clock, require_equal, same_locator
from smart_ads.application.stabilization_verification import (S16CheckContext, make_s16_check_context, verify_bucket_in_context, verify_s16_cutover_chain)
from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, ConsumerFeatureFlagContract
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, _typed_locator
from smart_ads.contracts.gate4_cutover import CutoverExecutionResult, Gate4VerificationRecord
from smart_ads.contracts.incident_rollback import (INCIDENT_ROLLBACK_ACTION, INCIDENT_ROLLBACK_DAG_SLOT, IncidentRollbackReceipt, IncidentRollbackResult, validate_incident_rollback_target_subject)
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.readiness_manifest import MigrationManifest
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_execution import RollbackQueryEntry, RollbackQueryLog
from smart_ads.contracts.rollback_protocol import MAX_TRANSITION_DURATION_MS, RollbackPrestateRecord, jcs_id_set_digest, sort_key_utf8, utc_iso_to_epoch_ms
from smart_ads.contracts.scalars import ClosedValidationError, validate_ed25519_key_id
from smart_ads.contracts.schemas import CollectionResult
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA
from smart_ads.contracts.stabilization import StabilizationHourBucket
from smart_ads.domain.capabilities import CapabilityInvalidationTransition
from smart_ads.domain.registry import PrivateRegistrySnapshot
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.consumer import ConsumerRoutingAnalyzerPort, P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

S16_INCIDENT_ROLLBACK_ROLE_KEYS: Final[tuple[str, ...]] = (
    "incident_rollback_authorizer", "cutover_authorizer", "cutover_executor", "reservation_service", "rollback_executor",
    "consumption_ledger", "readiness_builder", "readiness_validator", "readiness_authorizer", "readiness_attestation_executor",
    "readiness_attestor", "deployment_verifier", "workload_identity_verifier", "delivery_decision_owner", "registry_publisher",
    "gate4_policy_owner", "gate4_verifier", "certification_head_service", "certification_transition_authority",
    "protected_release_verifier", "toggle_executor", "hermes_runtime", "routing_runtime", "rollback_verifier",
    "monitoring_verifier", "hermes_deployment_surface_verifier", "consumer_routing_verifier")
_INCIDENT_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (("authorization", "incident_rollback_authorizer"), ("reservation", "reservation_service"), ("execution", "rollback_executor"), ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"))
_PREDECESSOR_PARITY: Final[tuple[str, ...]] = ("migration_run_context_locator", "tripartite_cutover_digest", "effective_cutover_at_utc", "consumer_repository", "consumer_commit_sha", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "flag_key", "routing_target")
_RECEIPT_RESULT_PARITY: Final[tuple[str, ...]] = ("migration_run_context_locator", "cutover_effect_proof_locator", "cutover_execution_result_locator", "cutover_execution_result_digest", "tripartite_cutover_digest", "effective_cutover_at_utc", "disqualifying_evidence_locators", "rollback_prestate_locator", "feature_flag_ack_locator", "rollback_drain_locator", "feature_flag_readback_locator", "final_flag_enabled", "write_plane_and_ibvi_ads_preserved", "effective_legacy_path_transition_at_utc")
_TRANSITION_ROUTE_FLAGS: Final[frozenset[tuple[str, bool]]] = frozenset({("gateway", True), ("legacy", False)})
_CERT_CORE_KEYS: Final[frozenset[str]] = frozenset("$schema migration_run_context_locator transition_locator certified_fingerprint_digest issued_at_utc valid_until_utc".split())

@dataclass(frozen=True, slots=True)
class VerifiedIncidentRollbackResult:
    """`incident_rollback_result/v1` verified with effect proof, disqualifying evidence, prestate & events."""
    result: IncidentRollbackResult; result_locator: ArtifactLocator; effect_proof_locator: ArtifactLocator
    cutover_result: CutoverExecutionResult; cutover_result_locator: ArtifactLocator; prestate_clock: BoundClock
    toggle_clock: BoundClock; ack_clock: BoundClock; drain_clock: BoundClock; readback_clock: BoundClock
    verified_at_us: int; clock_lower_us: int; clock_upper_us: int; role_keys_pinned: bool

@dataclass(frozen=True, slots=True)
class VerifiedIncidentRollbackReceipt:
    """`incident_rollback_receipt/v1` verified with query-log ID sets & final legacy readback."""
    receipt: IncidentRollbackReceipt; receipt_locator: ArtifactLocator; result_verified: VerifiedIncidentRollbackResult
    final_legacy_readback: ConsumerDeploymentReadback; clock_lower_us: int; clock_upper_us: int; role_keys_pinned: bool


def _key_id(record: Mapping[str, Any]) -> str | None:
    raw = record.get("integrity")
    integ = None if raw is None else P1Integrity.from_dict(raw, require_signed=False)
    return integ.key_id if integ is not None and integ.is_signed else None


def _make_incident_context(*, store: object, signature_verifier: object, require_signed: object, role_key_ids: object, rollback_role_key_ids: object, shadow_operator_key_ids: object, shadow_effect_key_ids: object, cert_7b_role_key_ids: object, cert_7b_algorithm_digests: object, allow_unpinned: object, expected_clock_key_id: object, expected_capability_registry_key_id: object, expected_gate4_verifier_identity: object = None, expected_validator_identity: object = None, routing_analyzer: object = None) -> tuple[S16CheckContext, str | None]:
    ctx = make_s16_check_context(store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id, required_roles=S16_INCIDENT_ROLLBACK_ROLE_KEYS, rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids, cert_7b_role_key_ids=cert_7b_role_key_ids, cert_7b_algorithm_digests=cert_7b_algorithm_digests, expected_gate4_verifier_identity=expected_gate4_verifier_identity, expected_validator_identity=expected_validator_identity, routing_analyzer=routing_analyzer)
    cap_key = None if expected_capability_registry_key_id is None else validate_ed25519_key_id(expected_capability_registry_key_id, field_name="expected_capability_registry_key_id")
    if cap_key is not None:
        if ctx.clock_key_id is not None and cap_key == ctx.clock_key_id: raise ClosedValidationError("expected_capability_registry_key_id: must be distinct from expected_clock_key_id")
        if ctx.role_key_ids is not None and cap_key in set(ctx.role_key_ids.values()): raise ClosedValidationError("expected_capability_registry_key_id: must be distinct from role_key_ids")
    return ctx, cap_key


def _check_successor_snapshot_cas(
    prior_snap: PrivateRegistrySnapshot, new_snap: PrivateRegistrySnapshot, inv: CapabilityInvalidationTransition,
    scope_ref: str, cand: Any, *, tenant_ref: str, label: str,
) -> None:
    if prior_snap.snapshot_id == new_snap.snapshot_id:
        raise ClosedValidationError(f"{label}: new_snapshot_id must differ from prior_snapshot")
    for attr in ("tenant_ref", "resource_ref_mapping_version", "key_identity", "domain_separator", "resource_mapping_contract_digest", "bindings", "authorized_scopes"):
        require_equal(getattr(prior_snap, attr), getattr(new_snap, attr), field_name=f"{label}.snapshot.{attr}")
    require_equal(new_snap.tenant_ref, tenant_ref, field_name=f"{label}.new_snapshot.tenant_ref")
    if len(prior_snap.capabilities) != len(new_snap.capabilities):
        raise ClosedValidationError(f"{label}: successor snapshot altered capability count")
    found = False
    for cap_old, cap_new in zip(prior_snap.capabilities, new_snap.capabilities, strict=True):
        if (cap_old.capability_ref, cap_old.resource_scope_ref) == (inv.capability_ref, scope_ref):
            found = True
            require_equal(cap_old.state, "live_certified", field_name=f"{label}.prior_snapshot.capability.state")
            if cap_new != replace(cap_old, state="invalidated"):
                raise ClosedValidationError(f"{label}: invalid target capability CAS mutation")
            require_equal(cap_old.driver_id, cand.driver_id, field_name=f"{label}.capability.driver_id")
            require_equal(cap_old.driver_contract_digest, cand.driver_contract_digest, field_name=f"{label}.capability.driver_contract_digest")
        elif cap_new != cap_old:
            raise ClosedValidationError(f"{label}: successor snapshot mutated unrelated capability {(cap_old.capability_ref, cap_old.resource_scope_ref)!r}")
    if not found:
        raise ClosedValidationError(f"{label}: target capability {(inv.capability_ref, scope_ref)!r} missing from prior_snapshot")


def _verify_disqualifying_cert_expiry(ctx: S16CheckContext, ev_loc: ArtifactLocator, cutover: CutoverExecutionResult, cutover_upper_us: int, inv_ts_us: int, active_head_loc: ArtifactLocator, *, label: str) -> int:
    head = ctx.load_dict(active_head_loc, "smart_ads/live_certification_head/v1", None, label=f"{label}.head")
    ctx.require_dict_signer(head, "certification_head_service", label=f"{label}.head")
    same_locator(ev_loc, ArtifactLocator.from_dict(head["certificate_locator"], expected_type=LIVE_CERTIFICATION_CERTIFICATE_SCHEMA), field_name=f"{label}.certificate_locator")
    cert_doc = ctx.load_dict(ev_loc, LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, _CERT_CORE_KEYS, label=label)
    ctx.require_dict_signer(cert_doc, "certification_transition_authority", label=label)
    same_locator(ArtifactLocator.from_dict(cert_doc["migration_run_context_locator"], expected_type=RUN_CONTEXT_SCHEMA), cutover.migration_run_context_locator, field_name=f"{label}.run")
    require_equal(cert_doc["certified_fingerprint_digest"], cutover.certified_fingerprint_digest, field_name=f"{label}.fingerprint")
    if not (cutover_upper_us < (cert_until_us := _ts_us(cert_doc["valid_until_utc"], field_name=f"{label}.valid_until_utc")) <= inv_ts_us): raise ClosedValidationError(f"{label}: covering certificate has not expired before transitioned_at_utc")
    check_no_timely_recertification(ctx, active_head_loc, head, cutover, cert_until_us, label=label)
    return cert_until_us


def _verify_capability_invalidation(
    ctx: S16CheckContext, d_loc: ArtifactLocator, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator, cap_key: str | None,
    observed_live_head_locator: object = None, *, cutover_upper_us: int, label: str,
) -> tuple[int, bool]:
    inv = ctx.model(d_loc, CapabilityInvalidationTransition, label=label)
    if cap_key is not None and (inv.integrity is None or inv.integrity.key_id != cap_key):
        raise ClosedValidationError(f"{label}.integrity.key_id: does not match expected_capability_registry_key_id")
    if inv.prior_state != "live_certified" or inv.transition_kind != "invalidate_live_certified" or inv.invalidated_live_certification_head_locator is None:
        raise ClosedValidationError(f"{label}: capability invalidation must retire live_certified state for cutover head")
    has_cert_ev = any(loc.artifact_type == LIVE_CERTIFICATION_CERTIFICATE_SCHEMA for loc in inv.disqualifying_evidence_locators)
    active_head_loc = resolve_and_verify_active_cert_head(ctx, cutover, inv, observed_live_head_locator, has_cert_ev=has_cert_ev, label=label)
    cert7b, adm, auth_snap_loc, _ = resolve_cutover_certified_driver(ctx, cutover, label=label)
    if inv.capability_ref not in adm.requested_capabilities:
        raise ClosedValidationError(f"{label}.capability_ref: not requested by cutover admitted collection")
    same_locator(inv.prior_snapshot_locator, auth_snap_loc, field_name=f"{label}.prior_snapshot_locator")
    require_equal(inv.prior_snapshot_digest, auth_snap_loc.content_digest, field_name=f"{label}.prior_snapshot_digest")
    prior_snap = ctx.model(inv.prior_snapshot_locator, PrivateRegistrySnapshot, label=f"{label}.prior_snapshot")
    new_snap = ctx.model(inv.new_snapshot_locator, PrivateRegistrySnapshot, label=f"{label}.new_snapshot")
    ctx.require_signer(prior_snap, "registry_publisher", label=f"{label}.prior_snapshot")
    ctx.require_signer(new_snap, "registry_publisher", label=f"{label}.new_snapshot")
    _check_successor_snapshot_cas(prior_snap, new_snap, inv, adm.resource_scope_ref, cert7b.candidate_execution, tenant_ref=cutover.tenant_ref, label=label)
    inv_ts_us, max_ev_up_us = _ts_us(inv.transitioned_at_utc, field_name=f"{label}.transitioned_at_utc"), cutover_upper_us
    for ev_idx, ev_loc in enumerate(inv.disqualifying_evidence_locators):
        ev_lbl = f"{label}.evidence[{ev_idx}]"
        if ev_loc.artifact_type == StabilizationHourBucket.SCHEMA:
            ev_b, _, ev_clk, slo_ok, identity_ok = verify_bucket_in_context(ctx, ev_loc, cutover, cut_loc, expected_index=None, outer_upper_us=None, max_eval_us=inv_ts_us, require_healthy=False, label=ev_lbl)
            if (slo_ok and identity_ok) or ev_clk.lower_us < cutover_upper_us or ev_clk.upper_us > inv_ts_us:
                raise ClosedValidationError(f"{ev_lbl}: bucket is healthy or outside [effective_cutover_at_utc, transitioned_at_utc]")
            require_equal(ev_b.migration_run_context_locator, cutover.migration_run_context_locator, field_name=f"{ev_lbl}.run")
            same_locator(ev_b.cutover_execution_result_locator, cut_loc, field_name=f"{ev_lbl}.cutover_execution_result_locator")
            max_ev_up_us = max(max_ev_up_us, ev_clk.upper_us)
        elif ev_loc.artifact_type == CollectionResult.SCHEMA:
            max_ev_up_us = max(max_ev_up_us, verify_disqualifying_collection_result(ctx, ev_loc, cutover, cert7b, adm, auth_snap_loc, prior_snap, inv.capability_ref, cutover_upper_us=cutover_upper_us, inv_ts_us=inv_ts_us, label=ev_lbl))
        elif ev_loc.artifact_type == LIVE_CERTIFICATION_CERTIFICATE_SCHEMA:
            max_ev_up_us = max(max_ev_up_us, _verify_disqualifying_cert_expiry(ctx, ev_loc, cutover, cutover_upper_us, inv_ts_us, active_head_loc, label=ev_lbl))
        else:
            raise ClosedValidationError(f"{ev_lbl}: unsupported disqualifying evidence schema {ev_loc.artifact_type!r}")
    p_iss, p_unt = _ts_us(prior_snap.issued_at_utc, field_name=f"{label}.prior_snapshot.issued_at_utc"), _ts_us(prior_snap.valid_until_utc, field_name=f"{label}.prior_snapshot.valid_until_utc")
    n_iss = _ts_us(new_snap.issued_at_utc, field_name=f"{label}.new_snapshot.issued_at_utc")
    if not (p_iss <= cutover_upper_us < p_unt and max_ev_up_us <= n_iss <= inv_ts_us):
        raise ClosedValidationError(f"{label}: snapshot or evidence chronology violated")
    return inv_ts_us, (not has_cert_ev or observed_live_head_locator is not None)


def _check_disqualifying(
    ctx: S16CheckContext, locs: tuple[ArtifactLocator, ...], cutover: CutoverExecutionResult, cut_loc: ArtifactLocator,
    observed_live_head_locator: object = None, *, cutover_upper_us: int, auth_issued_us: int, cap_key: str | None,
) -> tuple[int, bool]:
    if ctx.require_signed and not ctx.allow_unpinned and cap_key is None and any(
        loc.artifact_type == CapabilityInvalidationTransition.SCHEMA for loc in locs
    ):
        raise ClosedValidationError("expected_capability_registry_key_id: required when signed+pinned with capability invalidation")
    latest_upper_us, cert_head_pinned = cutover_upper_us, True
    for idx, d_loc in enumerate(locs):
        lbl = f"incident_rollback.disqualifying_evidence[{idx}]"
        if d_loc.artifact_type == StabilizationHourBucket.SCHEMA:
            bucket, _, b_clk, slo_ok, identity_ok = verify_bucket_in_context(
                ctx, d_loc, cutover, cut_loc, expected_index=None, outer_upper_us=None, max_eval_us=auth_issued_us,
                require_healthy=False, label=lbl,
            )
            if slo_ok and identity_ok:
                raise ClosedValidationError(f"{lbl}: healthy non-drifting bucket is not disqualifying evidence")
            ev_low_us, ev_up_us = b_clk.lower_us, b_clk.upper_us
            require_equal(bucket.migration_run_context_locator, cutover.migration_run_context_locator, field_name=f"{lbl}.run")
            same_locator(bucket.cutover_execution_result_locator, cut_loc, field_name=f"{lbl}.cutover_execution_result_locator")
        else:
            ev_low_us, ok_p = _verify_capability_invalidation(ctx, d_loc, cutover, cut_loc, cap_key, observed_live_head_locator, cutover_upper_us=cutover_upper_us, label=lbl)
            ev_up_us, cert_head_pinned = ev_low_us, cert_head_pinned and ok_p
        if ev_up_us > auth_issued_us:
            raise ClosedValidationError(f"{lbl}: later than authorization.issued_at_utc")
        if ev_low_us < cutover_upper_us:
            raise ClosedValidationError(f"{lbl}: precedes effective_cutover_at_utc interval")
        latest_upper_us = max(latest_upper_us, ev_up_us)
    return latest_upper_us, cert_head_pinned


def _check_prestate(
    ctx: S16CheckContext, result: IncidentRollbackResult, cutover: CutoverExecutionResult, min_us: int, auth_issued_us: int,
) -> BoundClock:
    lbl = "incident_rollback.prestate"
    pre = ctx.model(result.rollback_prestate_locator, RollbackPrestateRecord, label=lbl)
    same_locator(pre.locator(), result.rollback_prestate_locator, field_name=f"{lbl}.locator")
    require_equal(pre.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"{lbl}.rollback_mode")
    ctx.require_signer(pre, "rollback_verifier", label=lbl)
    for name in ("migration_run_context_locator", "consumer_repository", "consumer_commit_sha", "consumer_deployment_readback_locator", "consumer_deployment_readback_digest", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "routing_target"):
        require_equal(getattr(pre, name), getattr(result, name), field_name=f"{lbl}.{name}")
    require_equal(pre.consumer_deployment_readback_locator, cutover.consumer_deployment_readback_locator, field_name=f"{lbl}.consumer_deployment_readback_locator (cutover)")
    require_equal(pre.flag_readback_probe.flag_key, result.flag_key, field_name=f"{lbl}.flag_readback_probe.flag_key")
    pre_clk = authenticate_s16_bound_clock(ctx, pre.clock_attestation_locator, pre.recorded_at_utc, label=lbl)  # type: ignore[arg-type]
    if not (min_us <= pre_clk.lower_us and pre_clk.upper_us < auth_issued_us): raise ClosedValidationError(f"{lbl}.recorded_at_utc: outside [disqualifying_evidence, authorization.issued_at_utc)")
    for attr in ("flag_readback_probe", "fallback_health_probe"):
        probe = getattr(pre, attr)
        p_clk = authenticate_s16_bound_clock(ctx, probe.probe_clock_attestation_locator, probe.probed_at_utc, label=f"{lbl}.{attr}")  # type: ignore[arg-type]
        if p_clk.lower_us < min_us or p_clk.timestamp_us > pre_clk.timestamp_us or p_clk.upper_us > auth_issued_us:
            raise ClosedValidationError(f"{lbl}.{attr}.probed_at_utc: outside incident prestate window")
    return pre_clk


def _check_events(
    ctx: S16CheckContext, res: IncidentRollbackResult, inc_auth_loc: ArtifactLocator,
) -> tuple[tuple[RollbackToggleEvent, FeatureFlagAckRecord, RollbackDrainRecord, FeatureFlagReadbackRecord], tuple[BoundClock, ...]]:
    specs = (
        (RollbackToggleEvent, res.toggle_event_locator, "toggle_executor", "toggled_at_utc", "toggle_event"),
        (FeatureFlagAckRecord, res.feature_flag_ack_locator, "hermes_runtime", "acked_at_utc", "feature_flag_ack"),
        (RollbackDrainRecord, res.rollback_drain_locator, "routing_runtime", "drained_at_utc", "rollback_drain"),
        (FeatureFlagReadbackRecord, res.feature_flag_readback_locator, "hermes_runtime", "readback_at_utc", "feature_flag_readback"),
    )
    recs, clks = [], []
    for cls, loc, role, ts_attr, name in specs:
        lbl = f"incident_rollback.{name}"
        rec = ctx.model(loc, cls, label=lbl)
        same_locator(rec.locator(), loc, field_name=f"{lbl}.locator")
        require_equal(rec.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"{lbl}.rollback_mode")
        ctx.require_signer(rec, role, label=lbl)
        require_equal(rec.migration_run_context_locator, res.migration_run_context_locator, field_name=f"{lbl}.run")
        clks.append(authenticate_s16_bound_clock(ctx, rec.clock_attestation_locator, getattr(rec, ts_attr), label=lbl))  # type: ignore[arg-type]
        recs.append(rec)
    tog, ack, drn, rbk = recs[0], recs[1], recs[2], recs[3]
    same_locator(tog.authorization_locator, inc_auth_loc, field_name="toggle_event.authorization_locator")
    same_locator(ack.toggle_event_locator, res.toggle_event_locator, field_name="feature_flag_ack.toggle_event_locator")
    same_locator(drn.toggle_event_locator, res.toggle_event_locator, field_name="rollback_drain.toggle_event_locator")
    same_locator(rbk.drain_record_locator, res.rollback_drain_locator, field_name="feature_flag_readback.drain_record_locator")
    require_equal(tuple(ack.observed_boundary_query_ids), tuple(tog.boundary_query_ids), field_name="ack.observed_boundary_query_ids")
    for obj, nm in ((tog, "toggle_event"), (ack, "feature_flag_ack"), (rbk, "feature_flag_readback")):
        require_equal(obj.flag_key, res.flag_key, field_name=f"{nm}.flag_key")
        require_equal(obj.routing_target, res.routing_target, field_name=f"{nm}.routing_target")
    worst_us = max(clks[1].upper_us, clks[2].upper_us) - clks[0].lower_us
    if worst_us > MAX_TRANSITION_DURATION_MS * US_PER_MS: raise ClosedValidationError(f"incident_rollback: authenticated worst-case transition {worst_us / US_PER_MS:.3f} ms exceeds {MAX_TRANSITION_DURATION_MS} ms")
    return (tog, ack, drn, rbk), tuple(clks)


def _check_chronology(
    pre_clk: BoundClock, res_clk: BoundClock, clks: tuple[BoundClock, ...],
    auth: Mapping[str, Any], times: tuple[str, str, str, str], res: IncidentRollbackResult,
) -> None:
    reserved_str, executed_str, consumed_str, verified_str = times
    valid_until_us = _ts_us(auth["valid_until_utc"], field_name="authorization.valid_until_utc")
    issued_us = _ts_us(auth["issued_at_utc"], field_name="authorization.issued_at_utc")
    res_us = _ts_us(reserved_str, field_name="reservation.reserved_at_utc")
    trans_us = utc_iso_to_epoch_ms(res.effective_legacy_path_transition_at_utc, field_name="effective_legacy_path_transition_at_utc") * US_PER_MS
    exec_us = _ts_us(executed_str, field_name="execution.executed_at_utc")
    cons_us = _ts_us(consumed_str, field_name="consumption.consumed_at_utc")
    ver_us = _ts_us(verified_str, field_name="effect_proof.verified_at_utc")
    points = (
        ("prestate.recorded_at_utc", pre_clk.lower_us, pre_clk.upper_us),
        ("authorization.issued_at_utc", issued_us, issued_us), ("reservation.reserved_at_utc", res_us, res_us),
        ("toggle_epoch_ms", clks[0].lower_us, clks[0].upper_us), ("ack_epoch_ms", clks[1].lower_us, clks[1].upper_us),
        ("drain_epoch_ms", clks[2].lower_us, clks[2].upper_us), ("effective_legacy_path_transition_at_utc", trans_us, trans_us),
        ("readback_epoch_ms", clks[3].lower_us, clks[3].upper_us), ("result.completed_at_utc", res_clk.lower_us, res_clk.upper_us),
        ("execution.executed_at_utc", exec_us, exec_us), ("consumption.consumed_at_utc", cons_us, cons_us),
        ("effect_proof.verified_at_utc", ver_us, ver_us),
    )
    for (p_name, _, prev_up), (name, low, _) in zip(points, points[1:]):
        if low <= prev_up: raise ClosedValidationError(f"incident_rollback: chronology violated ({p_name} >= {name})")
    if trans_us - clks[0].lower_us > MAX_TRANSITION_DURATION_MS * US_PER_MS: raise ClosedValidationError(f"incident_rollback: effective_legacy_path_transition_at_utc exceeds {MAX_TRANSITION_DURATION_MS} ms transition bound")
    if clks[0].upper_us >= valid_until_us or exec_us >= valid_until_us: raise ClosedValidationError("incident_rollback: toggle or execution exceeded authorization valid_until_utc")


def _check_auth_independence(
    proof: Mapping[str, Any], inc_auth: Mapping[str, Any], cut_auth: Mapping[str, Any],
    result: IncidentRollbackResult, cut_loc: ArtifactLocator,
) -> ArtifactLocator:
    inc_auth_loc = ArtifactLocator.from_dict(proof["authorization_locator"], expected_type="smart_ads/authorization_receipt/v1")
    if canonicalize_jcs(inc_auth_loc.to_dict()) == canonicalize_jcs(ArtifactLocator.from_dict(proof["reservation_locator"]).to_dict()):
        raise ClosedValidationError("incident_rollback: authorization == reservation")
    if canonicalize_jcs(inc_auth["subject"]) == canonicalize_jcs(cut_auth["subject"]) or inc_auth["single_use_nonce"] == cut_auth["single_use_nonce"]:
        raise ClosedValidationError("incident_rollback.authorization: reuses cutover nonce or subject")
    if _key_id(inc_auth) is not None and _key_id(inc_auth) == _key_id(cut_auth):
        raise ClosedValidationError("incident_rollback.authorization.integrity.key_id: must differ from cutover_authorizer")
    expected_preds = (result.cutover_effect_proof_locator, cut_loc, result.rollback_prestate_locator, *result.disqualifying_evidence_locators)
    present = require_exact_predecessors(inc_auth, expected_preds, label="incident_rollback.authorization")
    if present != {canonicalize_jcs(loc.to_dict()) for loc in expected_preds}:
        raise ClosedValidationError("incident_rollback.authorization.predecessor_locators: unexpected predecessor locator")
    return inc_auth_loc


def _verify_result_in_context(
    ctx: S16CheckContext, *, effect_proof_locator: object, result_locator: object,
    outer_upper_us: int | None, cap_key: str | None, allow_hist_res_clk: bool = False,
    observed_live_certification_head_locator: object = None,
) -> VerifiedIncidentRollbackResult:
    res_loc = _typed_locator(result_locator, field_name="incident_rollback_result_locator", expected_type=IncidentRollbackResult.SCHEMA)
    result = ctx.model(res_loc, IncidentRollbackResult, label="incident_rollback_result")
    same_locator(result.locator(), res_loc, field_name="incident_rollback_result.locator")
    ctx.require_signer(result, "rollback_executor", label="incident_rollback_result")
    res_clk = (authenticate_s16_bound_clock if allow_hist_res_clk else authenticate_bound_clock)(ctx, result.clock_attestation_locator, result.completed_at_utc, label="incident_rollback_result")  # type: ignore[arg-type]
    if outer_upper_us is not None and res_clk.timestamp_us > outer_upper_us:
        raise ClosedValidationError("incident_rollback_result.completed_at_utc: later than caller clock upper bound")
    proof_loc = _typed_locator(effect_proof_locator, field_name="effect_proof_locator", expected_type=EffectProof.SCHEMA)
    proof, inc_auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=proof_loc, expected_action=INCIDENT_ROLLBACK_ACTION,
        expected_dag_slot=INCIDENT_ROLLBACK_DAG_SLOT, expected_result_schema=IncidentRollbackResult.SCHEMA,
        expected_result_locator=res_loc, subject_validator=lambda s: validate_incident_rollback_target_subject(s, result),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed,
        expected_key_ids=ctx.effect_keys(_INCIDENT_EFFECT_ROLES), allow_unpinned=ctx.allow_unpinned,
        max_verified_at_utc_us=outer_upper_us,
    )
    auth_issued_us = _ts_us(inc_auth["issued_at_utc"], field_name="authorization.issued_at_utc")
    cutover, cut_loc, _, _, cut_auth, cut_pre_clk = verify_s16_cutover_chain(
        ctx, result.cutover_effect_proof_locator, result.cutover_execution_result_locator,
        max_proof_verified_us=min(auth_issued_us, res_clk.timestamp_us), label="incident_rollback_result",
    )
    for name in _PREDECESSOR_PARITY:
        require_equal(getattr(result, name), getattr(cutover, name), field_name=f"incident_rollback_result.{name}")
    inc_auth_loc = _check_auth_independence(proof, inc_auth, cut_auth, result, cut_loc)
    max_disq_us, cert_head_pinned = _check_disqualifying(ctx, result.disqualifying_evidence_locators, cutover, cut_loc, observed_live_certification_head_locator, cutover_upper_us=cut_pre_clk.upper_us, auth_issued_us=auth_issued_us, cap_key=cap_key)
    pre_clk = _check_prestate(ctx, result, cutover, max_disq_us, auth_issued_us)
    _, clks = _check_events(ctx, result, inc_auth_loc)
    resv = chain_record(ctx, proof, "reservation_locator", AuthorizationReservationRecord, label="incident_rollback")  # type: ignore[arg-type]
    exec_r = chain_record(ctx, proof, "execution_locator", ExecutionReceipt, label="incident_rollback")  # type: ignore[arg-type]
    cons = chain_record(ctx, proof, "consumption_locator", AuthorizationConsumptionRecord, label="incident_rollback")  # type: ignore[arg-type]
    _check_chronology(pre_clk, res_clk, clks, inc_auth, (resv["reserved_at_utc"], exec_r["executed_at_utc"], cons["consumed_at_utc"], proof["verified_at_utc"]), result)
    return VerifiedIncidentRollbackResult(
        result, res_loc, proof_loc, cutover, cut_loc, pre_clk, clks[0], clks[1], clks[2], clks[3],
        _ts_us(proof["verified_at_utc"], field_name="verified_at_utc"), res_clk.lower_us, res_clk.upper_us,
        ctx.all_pinned() and cert_head_pinned and (cap_key is not None or not any(loc.artifact_type == CapabilityInvalidationTransition.SCHEMA for loc in result.disqualifying_evidence_locators)),
    )


def verify_incident_rollback_result(
    *, store: CellObjectStorePort, effect_proof_locator: ArtifactLocator, incident_rollback_result_locator: ArtifactLocator,
    clock: ClockAttestation | None = None, previous_clock: ClockAttestation | None = None,
    role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None,
    shadow_operator_key_ids: Mapping[str, str] | None = None, shadow_effect_key_ids: Mapping[str, str] | None = None,
    cert_7b_role_key_ids: Mapping[str, str] | None = None, cert_7b_algorithm_digests: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None, routing_analyzer: ConsumerRoutingAnalyzerPort | None = None, expected_capability_registry_key_id: str | None = None,
    expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity | None = None, expected_validator_identity: ExpectedValidatorIdentity | None = None,
    observed_live_certification_head_locator: ArtifactLocator | None = None,
) -> VerifiedIncidentRollbackResult:
    """Verify `incident_rollback_result/v1`, its post-cutover effect proof, disqualifying evidence, prestate & events."""
    ctx, cap_key = _make_incident_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids,
        rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids,
        shadow_effect_key_ids=shadow_effect_key_ids, cert_7b_role_key_ids=cert_7b_role_key_ids,
        cert_7b_algorithm_digests=cert_7b_algorithm_digests, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id,
        expected_capability_registry_key_id=expected_capability_registry_key_id, expected_gate4_verifier_identity=expected_gate4_verifier_identity,
        expected_validator_identity=expected_validator_identity, routing_analyzer=routing_analyzer)
    bounds = outer_clock_bounds(ctx, clock, previous_clock)  # type: ignore[arg-type]
    return _verify_result_in_context(
        ctx, effect_proof_locator=effect_proof_locator, result_locator=incident_rollback_result_locator,
        outer_upper_us=None if bounds is None else bounds[1], cap_key=cap_key,
        observed_live_certification_head_locator=observed_live_certification_head_locator,
    )


def _validate_injected_ids(raw: object) -> tuple[str, ...]:
    if isinstance(raw, (str, bytes, Mapping)) or not isinstance(raw, Sequence) or not raw:
        raise ClosedValidationError("observed_injected_query_ids: expected non-empty sequence of non-empty str")
    ids: list[str] = []
    for idx, val in enumerate(raw):
        if type(val) is not str or not val.strip():
            raise ClosedValidationError(f"observed_injected_query_ids[{idx}]: expected non-empty str")
        ids.append(val)
    if len(set(ids)) != len(ids):
        raise ClosedValidationError("observed_injected_query_ids: duplicate query_id")
    return tuple(sorted(ids, key=sort_key_utf8))


def _check_query_log(
    ctx: S16CheckContext, receipt: IncidentRollbackReceipt, verified: VerifiedIncidentRollbackResult,
    rcpt_lower_us: int, injected_ids: tuple[str, ...],
) -> None:
    lbl = "incident_rollback.query_log"
    log = ctx.model(receipt.rollback_query_log_locator, RollbackQueryLog, label=lbl)
    require_equal(log.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"{lbl}.rollback_mode")
    ctx.require_signer(log, "rollback_verifier", label=lbl)
    require_equal(log.migration_run_context_locator, receipt.migration_run_context_locator, field_name=f"{lbl}.run")
    require_equal(log.toggle_event_locator, receipt.rollback_toggle_event_locator, field_name=f"{lbl}.toggle_event_locator")
    log_clk = authenticate_s16_bound_clock(ctx, log.clock_attestation_locator, log.log_captured_at_utc, label=lbl)  # type: ignore[arg-type]
    if log_clk.upper_us > rcpt_lower_us:
        raise ClosedValidationError(f"{lbl}.log_captured_at_utc: interval exceeds receipt.completed_at_utc")
    entries = tuple(log.entries)
    if len({e.query_id for e in entries}) != len(entries):
        raise ClosedValidationError(f"{lbl}: duplicate query_id values")
    tog = ctx.model(receipt.rollback_toggle_event_locator, RollbackToggleEvent, label=f"{lbl}.toggle_event")
    drn = ctx.model(receipt.rollback_drain_locator, RollbackDrainRecord, label=f"{lbl}.drain")
    m_tog = log_clk.uncertainty_ms + 2 * verified.toggle_clock.uncertainty_ms
    m_drn = log_clk.uncertainty_ms + 2 * verified.drain_clock.uncertainty_ms
    _check_log_phases(entries, tog, drn, (m_tog, m_drn), (verified, log_clk), receipt, injected_ids)


def _check_log_phases(
    entries: tuple[RollbackQueryEntry, ...], tog: RollbackToggleEvent, drn: RollbackDrainRecord,
    margins: tuple[int, int], clocks: tuple[VerifiedIncidentRollbackResult, BoundClock],
    receipt: IncidentRollbackReceipt, injected_ids: tuple[str, ...],
) -> None:
    m_tog, m_drn = margins
    verified, log_clk = clocks
    tog_ms, drn_ms = tog.toggle_epoch_ms, drn.drain_epoch_ms
    pre: list[RollbackQueryEntry] = []
    trans: list[RollbackQueryEntry] = []
    post: list[RollbackQueryEntry] = []
    for e in entries:
        d = e.dispatch_epoch_ms
        if tog_ms - m_tog <= d < tog_ms or drn_ms < d <= drn_ms + m_drn:
            raise ClosedValidationError(f"query_log[{e.query_id!r}]: dispatched inside cross-clock guard band")
        (pre if d < tog_ms - m_tog else trans if d <= drn_ms else post).append(e)
    _check_partition_semantics(pre, trans, post, tog, verified, m_drn)
    if max(e.completion_epoch_ms for e in entries) * US_PER_MS > log_clk.lower_us:
        raise ClosedValidationError("query_log: query completion after log_captured_at_utc lower bound")
    for e in pre:
        if tog_ms - m_tog <= e.completion_epoch_ms <= tog_ms + m_tog:
            raise ClosedValidationError(f"query_log[{e.query_id!r}]: ambiguous completion in [tog - m_tog, tog + m_tog]")
    inflight = {e.query_id for e in pre if e.completion_epoch_ms > tog_ms + m_tog}
    exp_drain = tuple(sorted(inflight | set(tog.boundary_query_ids), key=sort_key_utf8))
    if tuple(drn.drained_query_ids) != exp_drain:
        raise ClosedValidationError("query_log.drain: drained_query_ids != in-flight + boundary set")
    by_id = {e.query_id: e for e in entries}
    for qid in exp_drain:
        if (by_id[qid].completion_epoch_ms + log_clk.uncertainty_ms) * US_PER_MS > verified.drain_clock.lower_us:
            raise ClosedValidationError(f"query_log[{qid!r}]: drained completion interval exceeds drain_clock lower bound")
    _check_receipt_stats(receipt, pre, trans, post, entries, drn_ms - tog_ms, injected_ids, tog)


def _check_partition_semantics(
    pre: list[RollbackQueryEntry], trans: list[RollbackQueryEntry], post: list[RollbackQueryEntry],
    tog: RollbackToggleEvent, verified: VerifiedIncidentRollbackResult, m_drn: int,
) -> None:
    if not pre or not trans or not post:
        raise ClosedValidationError("query_log: pre, transition and post partitions must all be non-empty")
    rbk_ms = (verified.readback_clock.upper_us + US_PER_MS - 1) // US_PER_MS
    if verified.prestate_clock.upper_us > min(e.dispatch_epoch_ms for e in pre) * US_PER_MS:
        raise ClosedValidationError("query_log.pre: dispatch precedes prestate.recorded_at_utc upper bound")
    if min(e.dispatch_epoch_ms for e in post) < max(rbk_ms, verified.drain_clock.timestamp_us // US_PER_MS + m_drn + 1):
        raise ClosedValidationError("query_log.post: post dispatch must wait for max(readback_upper_ms, drain_ms + m_drn + 1)")
    for e in pre:
        if e.route != "gateway" or e.observed_flag_enabled is not True or e.status != "ok" or e.boundary_member is not False:
            raise ClosedValidationError(f"query_log.pre[{e.query_id!r}]: invalid pre-toggle attributes")
    if {e.query_id for e in trans} != set(tog.boundary_query_ids) or len(trans) != len(tog.boundary_query_ids):
        raise ClosedValidationError("query_log.transition: must match toggle.boundary_query_ids")
    for e in trans:
        if (e.route, e.observed_flag_enabled) not in _TRANSITION_ROUTE_FLAGS or e.status != "ok" or e.boundary_member is not True:
            raise ClosedValidationError(f"query_log.transition[{e.query_id!r}]: invalid transition probe")
    for e in post:
        if e.route != "legacy" or e.observed_flag_enabled is not False or e.status != "ok" or e.boundary_member is not False:
            raise ClosedValidationError(f"query_log.post[{e.query_id!r}]: invalid post-drain attributes")


def _check_receipt_stats(
    receipt: IncidentRollbackReceipt, pre: list[RollbackQueryEntry], trans: list[RollbackQueryEntry],
    post: list[RollbackQueryEntry], entries: tuple[RollbackQueryEntry, ...], duration_ms: int,
    injected_ids: tuple[str, ...], tog: RollbackToggleEvent,
) -> None:
    def _ids(items: list[RollbackQueryEntry] | tuple[RollbackQueryEntry, ...]) -> tuple[str, ...]:
        return tuple(sorted({e.query_id for e in items}, key=sort_key_utf8))

    completed_ids = _ids(entries)
    if not set(tog.boundary_query_ids) <= set(injected_ids) or set(injected_ids) != set(completed_ids):
        raise ClosedValidationError("incident_rollback.query_log: injected vs completed query_id set mismatch")
    for name, expected in (
        ("gateway_id_set_digest", jcs_id_set_digest(_ids(pre))),
        ("transition_probe_id_set_digest", jcs_id_set_digest(_ids(trans))),
        ("legacy_id_set_digest", jcs_id_set_digest(_ids(post))),
        ("injected_id_set_digest", jcs_id_set_digest(injected_ids)),
        ("completed_id_set_digest", jcs_id_set_digest(completed_ids)),
        ("gateway_success_count", len(pre)),
        ("legacy_success_count", len(post)),
        ("transition_probe_count", len(trans)),
        ("transition_duration_ms", duration_ms),
    ):
        require_equal(getattr(receipt, name), expected, field_name=f"incident_rollback_receipt.{name}")


def _check_final_readback(
    ctx: S16CheckContext, receipt: IncidentRollbackReceipt, verified: VerifiedIncidentRollbackResult, rcpt_lower_us: int,
) -> ConsumerDeploymentReadback:
    lbl, cut = "incident_rollback.final_legacy_readback", verified.cutover_result
    final_rb = ctx.model(receipt.final_legacy_readback_locator, ConsumerDeploymentReadback, label=lbl)
    same_locator(final_rb.locator(), receipt.final_legacy_readback_locator, field_name=f"{lbl}.locator")
    ctx.require_signer(final_rb, "hermes_deployment_surface_verifier", label=lbl)
    rb_clk = authenticate_s16_bound_clock(ctx, final_rb.clock_attestation_locator, final_rb.captured_at_utc, label=lbl)  # type: ignore[arg-type]
    if not (verified.readback_clock.upper_us <= rb_clk.lower_us and rb_clk.upper_us <= rcpt_lower_us):
        raise ClosedValidationError(f"{lbl}.captured_at_utc: interval outside [feature_flag_readback, receipt.completed_at_utc]")
    cut_rb = ctx.model(cut.consumer_deployment_readback_locator, ConsumerDeploymentReadback, label="cutover_readback")
    ff = ctx.model(cut.consumer_feature_flag_contract_locator, ConsumerFeatureFlagContract, label=f"{lbl}.feature_flag_contract")
    g4 = ctx.model(cut.gate4_verification_record_locator, Gate4VerificationRecord, label=f"{lbl}.gate4")
    manifest = ctx.model(g4.manifest_locator, MigrationManifest, label=f"{lbl}.manifest")
    dep_res_loc, dep_res = verify_manifest_deployment_config_slot(ctx, manifest, expected_repo=cut.consumer_repository, expected_commit_sha=cut.consumer_commit_sha, label=lbl)
    check_s16_readback_parity(final_rb, cut, ff, dep_res_loc, dep_res, label=lbl)
    verify_s16_readback_evidence(ctx, cut, ff, cut_rb, final_rb, label=lbl)
    return final_rb


def verify_incident_rollback_receipt(
    *, store: CellObjectStorePort, receipt_locator: ArtifactLocator, observed_injected_query_ids: Sequence[str],
    clock: ClockAttestation | None = None, previous_clock: ClockAttestation | None = None,
    role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None,
    shadow_operator_key_ids: Mapping[str, str] | None = None, shadow_effect_key_ids: Mapping[str, str] | None = None,
    cert_7b_role_key_ids: Mapping[str, str] | None = None, cert_7b_algorithm_digests: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None, routing_analyzer: ConsumerRoutingAnalyzerPort | None = None, expected_capability_registry_key_id: str | None = None,
    expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity | None = None, expected_validator_identity: ExpectedValidatorIdentity | None = None,
    observed_live_certification_head_locator: ArtifactLocator | None = None,
) -> VerifiedIncidentRollbackReceipt:
    """Verify `incident_rollback_receipt/v1`, linked result/effect chain, independent query IDs & final readback."""
    injected_ids = _validate_injected_ids(observed_injected_query_ids)
    ctx, cap_key = _make_incident_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids,
        rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids,
        shadow_effect_key_ids=shadow_effect_key_ids, cert_7b_role_key_ids=cert_7b_role_key_ids,
        cert_7b_algorithm_digests=cert_7b_algorithm_digests, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id,
        expected_capability_registry_key_id=expected_capability_registry_key_id, expected_gate4_verifier_identity=expected_gate4_verifier_identity,
        expected_validator_identity=expected_validator_identity, routing_analyzer=routing_analyzer)
    bounds = outer_clock_bounds(ctx, clock, previous_clock)  # type: ignore[arg-type]
    rcpt_loc = _typed_locator(receipt_locator, field_name="receipt_locator", expected_type=IncidentRollbackReceipt.SCHEMA)
    receipt = ctx.model(rcpt_loc, IncidentRollbackReceipt, label="incident_rollback_receipt")
    same_locator(receipt.locator(), rcpt_loc, field_name="incident_rollback_receipt.locator")
    ctx.require_signer(receipt, "rollback_verifier", label="incident_rollback_receipt")
    rcpt_clk = authenticate_bound_clock(ctx, receipt.clock_attestation_locator, receipt.completed_at_utc, label="incident_rollback_receipt")  # type: ignore[arg-type]
    if bounds is not None and rcpt_clk.timestamp_us > bounds[1]: raise ClosedValidationError("incident_rollback_receipt.completed_at_utc: later than caller clock upper bound")
    verified = _verify_result_in_context(ctx, effect_proof_locator=receipt.incident_rollback_effect_proof_locator, result_locator=receipt.incident_rollback_result_locator, outer_upper_us=None if bounds is None else bounds[1], cap_key=cap_key, allow_hist_res_clk=True, observed_live_certification_head_locator=observed_live_certification_head_locator)
    res = verified.result
    for name in _RECEIPT_RESULT_PARITY:
        require_equal(getattr(receipt, name), getattr(res, name), field_name=f"incident_rollback_receipt.{name}")
    require_equal(receipt.rollback_toggle_event_locator, res.toggle_event_locator, field_name="incident_rollback_receipt.rollback_toggle_event_locator")
    if verified.verified_at_us > rcpt_clk.lower_us or verified.clock_upper_us > rcpt_clk.lower_us: raise ClosedValidationError("incident_rollback_receipt.completed_at_utc: precedes result completion or effect proof")
    _check_query_log(ctx, receipt, verified, rcpt_clk.lower_us, injected_ids)
    final_rb = _check_final_readback(ctx, receipt, verified, rcpt_clk.lower_us)
    return VerifiedIncidentRollbackReceipt(receipt, rcpt_loc, verified, final_rb, rcpt_clk.lower_us, rcpt_clk.upper_us, verified.role_keys_pinned)


__all__ = ["S16_INCIDENT_ROLLBACK_ROLE_KEYS", "VerifiedIncidentRollbackReceipt", "VerifiedIncidentRollbackResult", "verify_incident_rollback_receipt", "verify_incident_rollback_result"]
