"""Store-backed verifiers for legacy read retirement effect, 168-hour buckets, and record (S17 W7; ADR-0001 §§11.3, 12.3, 12.7).

Enforces ``R4-1`` (stabilization retention head pinned in authorization predecessors), 3-boundary re-enumeration
equality, strict chronology, per-bucket relative windows and observation coverage of retired set ``A``, and an
exhaustive store scan rejecting any unselected failing or malformed bucket for the same retirement result.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from smart_ads.application.legacy_surface_verification import (
    S17StrictProfile,
    VerifiedLegacyDeploymentReadback,
    VerifiedLegacyReadEndpointInventory,
    verify_legacy_deployment_readback,
    verify_legacy_read_endpoint_inventory,
    verify_reenumeration_equal,
)
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _ts_us
from smart_ads.application.readiness_manifest_slots import dict_locator
from smart_ads.application.rollback_drill_checks import BoundClock, authenticate_bound_clock, require_equal, same_locator
from smart_ads.application.stabilization_verification import (
    VerifiedStabilizationCompletion,
    verify_stabilization_period_completion,
)
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
    _typed_locator,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, loads_strict_json
from smart_ads.contracts.retention import RetentionRootSetHead
from smart_ads.contracts.retirement import (
    RETIREMENT_ACTION,
    RETIREMENT_BUCKET_COUNT,
    RETIREMENT_DAG_SLOT,
    RETIREMENT_REQUIRED_GAP_COUNT,
    RetirementExecutionResult,
    RetirementHourBucket,
    RetirementTarget,
    RetirementVerificationRecord,
    compute_retirement_bucket_window,
    compute_retirement_coverage_end_utc,
    validate_retirement_target_subject,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping

_LABEL_EFFECT: Final[str] = "retirement_effect_proof"
_LABEL_RESULT: Final[str] = "retirement_execution_result"
_LABEL_BUCKET: Final[str] = "retirement_hour_bucket"
_LABEL_RECORD: Final[str] = "retirement_verification_record"


@dataclass(frozen=True, slots=True)
class VerifiedRetirementEffect:
    """Verified ``legacy_read_retirement`` 4-record effect chain with stabilization and 3-boundary readbacks."""

    effect_proof: EffectProof
    effect_proof_locator: ArtifactLocator
    authorization: AuthorizationReceipt
    reservation: AuthorizationReservationRecord
    execution: ExecutionReceipt
    consumption: AuthorizationConsumptionRecord
    result: RetirementExecutionResult
    result_locator: ArtifactLocator
    inventory: VerifiedLegacyReadEndpointInventory
    stabilization: VerifiedStabilizationCompletion
    target_readback: VerifiedLegacyDeploymentReadback
    reservation_readback: VerifiedLegacyDeploymentReadback
    pre_effect_readback: VerifiedLegacyDeploymentReadback
    clock_lower_us: int
    clock_upper_us: int


@dataclass(frozen=True, slots=True)
class VerifiedRetirementHourBucket:
    """Verified ``retirement_hour_bucket/v1`` bound to its retirement effect, clocks, and SLO."""

    bucket: RetirementHourBucket
    bucket_locator: ArtifactLocator
    result: RetirementExecutionResult
    result_locator: ArtifactLocator
    slo_ok: bool
    clock_lower_us: int
    clock_upper_us: int


@dataclass(frozen=True, slots=True)
class VerifiedRetirementVerification:
    """Verified 168-hour ``retirement_verification_record/v1`` across contiguous relative buckets."""

    record: RetirementVerificationRecord
    record_locator: ArtifactLocator
    effect: VerifiedRetirementEffect
    bucket_count_verified: int
    clock_lower_us: int
    clock_upper_us: int


def _require_strict_profile(profile: object) -> S17StrictProfile:
    if type(profile) is not S17StrictProfile:
        raise ClosedValidationError("profile: expected S17StrictProfile")
    return profile


def _load_chain_member(
    profile: S17StrictProfile, proof: Mapping[str, Any], key: str, cls: type[Any], *, label: str
) -> dict[str, Any]:
    loc = dict_locator(proof, key, cls.SCHEMA, label=_LABEL_EFFECT)  # type: ignore[attr-defined]
    return profile.load_dict(loc, cls.SCHEMA, cls.CORE_KEYS, label=label)  # type: ignore[attr-defined]


def _load_retirement_effect_chain(
    profile: S17StrictProfile, ep_loc: ArtifactLocator
) -> tuple[
    dict[str, Any], RetirementExecutionResult, ArtifactLocator,
    dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any],
]:
    ep_doc = profile.load_dict(ep_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=_LABEL_EFFECT)
    profile.s16_ctx().require_dict_signer(ep_doc, "readiness_builder", label=_LABEL_EFFECT)
    res_loc = dict_locator(ep_doc, "action_result_locator", RetirementExecutionResult.SCHEMA, label=_LABEL_EFFECT)
    result = profile.model(res_loc, RetirementExecutionResult, label=_LABEL_RESULT)
    same_locator(result.locator(), res_loc, field_name=f"{_LABEL_RESULT}.locator")
    profile.require_s17_signer(result, "retirement_executor", label=_LABEL_RESULT)
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=profile.store, effect_proof_locator=ep_loc,
        expected_action=RETIREMENT_ACTION, expected_dag_slot=RETIREMENT_DAG_SLOT,
        expected_result_schema=RetirementExecutionResult.SCHEMA, expected_result_locator=res_loc,
        subject_validator=lambda subj: validate_retirement_target_subject(subj, result),
        signature_verifier=profile.signature_verifier, require_signed=True,
        expected_key_ids=profile.retirement_effect_keys(), allow_unpinned=False,
    )
    resv = _load_chain_member(profile, proof, "reservation_locator", AuthorizationReservationRecord, label="retirement_reservation")
    ex = _load_chain_member(profile, proof, "execution_locator", ExecutionReceipt, label="retirement_execution")
    cn = _load_chain_member(profile, proof, "consumption_locator", AuthorizationConsumptionRecord, label="retirement_consumption")
    return proof, result, res_loc, auth, resv, ex, cn


def _enforce_r4_1_and_stabilization(
    profile: S17StrictProfile, target: RetirementTarget, auth: Mapping[str, Any]
) -> VerifiedStabilizationCompletion:
    raw_preds = auth.get("predecessor_locators")
    if type(raw_preds) is not list:
        raise ClosedValidationError("retirement_authorization.predecessor_locators: expected JSON list")
    pred_jcs = {canonicalize_jcs(ArtifactLocator.from_dict(p).to_dict()) for p in raw_preds}
    head_loc = profile.stabilization_retention_root_set_head_locator
    stab_loc = target.stabilization_period_completion_record_locator
    if canonicalize_jcs(head_loc.to_dict()) not in pred_jcs:
        raise ClosedValidationError(
            "retirement_authorization.predecessor_locators: missing pinned stabilization retention_root_set_head_locator (R4-1)"
        )
    if canonicalize_jcs(stab_loc.to_dict()) not in pred_jcs:
        raise ClosedValidationError(
            "retirement_authorization.predecessor_locators: missing target stabilization_period_completion_record_locator (R4-1)"
        )
    ret_head = profile.model(head_loc, RetentionRootSetHead, label="stabilization_retention_root_set_head")
    same_locator(ret_head.locator(), head_loc, field_name="stabilization_retention_root_set_head.locator")
    profile.s16_ctx().require_signer(
        ret_head, "retention_root_set_service", label="stabilization_retention_root_set_head", pins="retention_role_key_ids"
    )
    head_issued_us = _ts_us(ret_head.issued_at_utc, field_name="stabilization_retention_root_set_head.issued_at_utc")
    auth_issued_us = _ts_us(auth["issued_at_utc"], field_name="retirement_authorization.issued_at_utc")
    if head_issued_us > auth_issued_us:
        raise ClosedValidationError(
            "retirement_authorization.issued_at_utc: precedes stabilization_retention_root_set_head.issued_at_utc"
        )
    return verify_stabilization_period_completion(
        completion_locator=stab_loc,
        observed_incident_rollback_locators=(),
        **profile.s16_stabilization_kwargs(),
    )


def _verify_boundary_readbacks(
    profile: S17StrictProfile,
    target: RetirementTarget,
    result: RetirementExecutionResult,
    inventory: VerifiedLegacyReadEndpointInventory,
) -> tuple[VerifiedLegacyDeploymentReadback, VerifiedLegacyDeploymentReadback, VerifiedLegacyDeploymentReadback]:
    stab_loc = target.stabilization_period_completion_record_locator
    verified: list[VerifiedLegacyDeploymentReadback] = []
    for rb_loc in (
        target.pre_effect_legacy_deployment_readback_locator,
        result.reservation_boundary_readback_locator,
        result.pre_effect_boundary_readback_locator,
    ):
        rb = verify_legacy_deployment_readback(rb_loc, profile=profile, stabilization_completion_locator=stab_loc)
        verify_reenumeration_equal(inventory.inventory, rb.readback)
        _check_boundary_capture_parity(rb, inventory, label=f"legacy_deployment_readback[{len(verified)}]")
        verified.append(rb)
    return verified[0], verified[1], verified[2]


_BOUNDARY_EQUAL_FIELDS: Final[tuple[str, ...]] = (
    "environment_ref", "cell_ref", "runtime_binary_digest", "capture_algorithm_digest",
)
_BOUNDARY_LOCATOR_FIELDS: Final[tuple[str, ...]] = (
    "legacy_surface_enumeration_contract_locator",
    "capture_tool_git_artifact_provenance_locator",
    "capture_tool_wheel_build_provenance_locator",
)


def _check_boundary_capture_parity(
    rb: VerifiedLegacyDeploymentReadback, inventory: VerifiedLegacyReadEndpointInventory, *, label: str
) -> None:
    """Bind a boundary readback to the inventory readback's environment, cell, runtime, and capture tooling.

    `deployment_source_set_digest` is deliberately not compared: a fresh boundary snapshot may itself be a
    deployment source, which legitimately changes that digest.
    """
    for name in _BOUNDARY_EQUAL_FIELDS:
        require_equal(getattr(rb.readback, name), getattr(inventory.readback, name), field_name=f"{label}.{name}")
    for name in _BOUNDARY_LOCATOR_FIELDS:
        same_locator(getattr(rb.readback, name), getattr(inventory.readback, name), field_name=f"{label}.{name}")


def _check_effect_parity(
    stabilization: VerifiedStabilizationCompletion,
    inventory: VerifiedLegacyReadEndpointInventory,
    result: RetirementExecutionResult,
) -> None:
    run_loc = stabilization.record.migration_run_context_locator
    same_locator(
        inventory.inventory.migration_run_context_locator,
        run_loc,
        field_name="legacy_read_endpoint_inventory.migration_run_context_locator",
    )
    same_locator(
        result.migration_run_context_locator,
        run_loc,
        field_name=f"{_LABEL_RESULT}.migration_run_context_locator",
    )
    require_equal(
        result.actual_changed_operation_ids,
        inventory.retired_read_operation_ids,
        field_name=f"{_LABEL_RESULT}.actual_changed_operation_ids",
    )
    require_equal(
        result.changed_preserved_operation_ids,
        (),
        field_name=f"{_LABEL_RESULT}.changed_preserved_operation_ids",
    )
    require_equal(
        result.retired_read_operation_ids_digest,
        inventory.inventory.retired_read_operation_ids_digest,
        field_name=f"{_LABEL_RESULT}.retired_read_operation_ids_digest",
    )
    require_equal(
        result.write_plane_and_ibvi_ads_preserved,
        True,
        field_name=f"{_LABEL_RESULT}.write_plane_and_ibvi_ads_preserved",
    )


def _check_effect_chronology(
    stabilization: VerifiedStabilizationCompletion,
    result: RetirementExecutionResult,
    readbacks: tuple[
        VerifiedLegacyDeploymentReadback,
        VerifiedLegacyDeploymentReadback,
        VerifiedLegacyDeploymentReadback,
    ],
    chain: tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]],
    res_clk: BoundClock,
) -> None:
    target_rb, resv_rb, pre_effect_rb = readbacks
    proof, auth, resv, ex, cn = chain
    ordered = (
        ("stabilization.completed_at_utc", _ts_us(stabilization.record.completed_at_utc, field_name="stabilization.completed_at_utc")),
        ("target_readback.captured_at_utc", _ts_us(target_rb.readback.captured_at_utc, field_name="target_readback.captured_at_utc")),
        ("authorization.issued_at_utc", _ts_us(auth["issued_at_utc"], field_name="authorization.issued_at_utc")),
        ("reservation.reserved_at_utc", _ts_us(resv["reserved_at_utc"], field_name="reservation.reserved_at_utc")),
        ("reservation_readback.captured_at_utc", _ts_us(resv_rb.readback.captured_at_utc, field_name="reservation_readback.captured_at_utc")),
        ("pre_effect_readback.captured_at_utc", _ts_us(pre_effect_rb.readback.captured_at_utc, field_name="pre_effect_readback.captured_at_utc")),
        ("result.effective_retirement_at_utc", _ts_us(result.effective_retirement_at_utc, field_name="result.effective_retirement_at_utc")),
        ("result.completed_at_utc", res_clk.timestamp_us),
    )
    for (p_name, p_us), (c_name, c_us) in zip(ordered, ordered[1:]):
        if p_us > c_us:
            raise ClosedValidationError(f"{_LABEL_EFFECT}: chronology violated ({p_name} > {c_name})")
    ex_us = _ts_us(ex["executed_at_utc"], field_name="execution.executed_at_utc")
    cn_us = _ts_us(cn["consumed_at_utc"], field_name="consumption.consumed_at_utc")
    proof_us = _ts_us(proof["verified_at_utc"], field_name="effect_proof.verified_at_utc")
    if not (res_clk.timestamp_us < ex_us <= cn_us <= proof_us):
        raise ClosedValidationError(f"{_LABEL_EFFECT}: post-result execution/consumption/proof chronology violated")


def verify_retirement_effect(
    effect_proof_locator: ArtifactLocator, *, profile: S17StrictProfile
) -> VerifiedRetirementEffect:
    """Verify the signed ``legacy_read_retirement`` 4-record effect chain, R4-1 stabilization, and 3 readbacks."""
    checked_profile = _require_strict_profile(profile)
    ep_loc = _typed_locator(effect_proof_locator, field_name="effect_proof_locator", expected_type=EffectProof.SCHEMA)
    proof, result, res_loc, auth, resv, ex, cn = _load_retirement_effect_chain(checked_profile, ep_loc)
    res_clk = authenticate_bound_clock(
        checked_profile.s16_ctx(), result.clock_attestation_locator, result.completed_at_utc, label=_LABEL_RESULT
    )
    target = validate_retirement_target_subject(
        require_mapping(auth["subject"], label="retirement_authorization.subject"), result
    )
    stabilization = _enforce_r4_1_and_stabilization(checked_profile, target, auth)
    inventory = verify_legacy_read_endpoint_inventory(
        target.legacy_read_endpoint_inventory_locator,
        profile=checked_profile,
        stabilization_completion_locator=target.stabilization_period_completion_record_locator,
    )
    readbacks = _verify_boundary_readbacks(checked_profile, target, result, inventory)
    _check_effect_parity(stabilization, inventory, result)
    _check_effect_chronology(stabilization, result, readbacks, (proof, auth, resv, ex, cn), res_clk)
    return VerifiedRetirementEffect(
        effect_proof=proof,  # type: ignore[arg-type]
        effect_proof_locator=ep_loc,
        authorization=auth,  # type: ignore[arg-type]
        reservation=resv,  # type: ignore[arg-type]
        execution=ex,  # type: ignore[arg-type]
        consumption=cn,  # type: ignore[arg-type]
        result=result,
        result_locator=res_loc,
        inventory=inventory,
        stabilization=stabilization,
        target_readback=readbacks[0],
        reservation_readback=readbacks[1],
        pre_effect_readback=readbacks[2],
        clock_lower_us=res_clk.lower_us,
        clock_upper_us=res_clk.upper_us,
    )


def _check_bucket_parity_and_slo(
    bucket: RetirementHourBucket,
    effect: VerifiedRetirementEffect,
    *,
    expected_index: int | None,
    label: str,
) -> None:
    for name, obs, exp in (
        ("migration_run_context_locator", bucket.migration_run_context_locator, effect.result.migration_run_context_locator),
        ("retirement_execution_result_locator", bucket.retirement_execution_result_locator, effect.result_locator),
        ("legacy_read_endpoint_inventory_locator", bucket.legacy_read_endpoint_inventory_locator, effect.inventory.inventory_locator),
    ):
        same_locator(obs, exp, field_name=f"{label}.{name}")
    for name, obs, exp in (
        ("retirement_execution_result_digest", bucket.retirement_execution_result_digest, effect.result_locator.content_digest),
        ("legacy_read_endpoint_inventory_digest", bucket.legacy_read_endpoint_inventory_digest, effect.inventory.inventory_locator.content_digest),
        ("retired_read_operation_ids_digest", bucket.retired_read_operation_ids_digest, effect.inventory.inventory.retired_read_operation_ids_digest),
        ("effective_retirement_at_utc", bucket.effective_retirement_at_utc, effect.result.effective_retirement_at_utc),
    ):
        require_equal(obs, exp, field_name=f"{label}.{name}")
    if expected_index is not None:
        require_equal(bucket.bucket_index, expected_index, field_name=f"{label}.bucket_index")
    exp_start, exp_end = compute_retirement_bucket_window(effect.result.effective_retirement_at_utc, bucket.bucket_index)
    require_equal(bucket.bucket_start_at_utc, exp_start, field_name=f"{label}.bucket_start_at_utc")
    require_equal(bucket.bucket_end_at_utc, exp_end, field_name=f"{label}.bucket_end_at_utc")
    obs_ids = tuple(obs.operation_id for obs in bucket.retired_read_call_observations)
    if obs_ids != effect.inventory.retired_read_operation_ids:
        raise ClosedValidationError(f"{label}.retired_read_call_observations: operation_ids diverge from retired set A")
    slo_ok = (
        bucket.retirement_slo_met is True
        and bucket.routing_coverage_complete is True
        and bucket.direct_legacy_read_call_count == 0
        and bucket.gateway_query_count > 0
        and all(hb.healthy is True for hb in bucket.monitor_heartbeats)
        and all(obs.direct_call_count == 0 for obs in bucket.retired_read_call_observations)
    )
    if not slo_ok:
        raise ClosedValidationError(f"{label}: retirement SLO or monitor health check failed")


def _verify_bucket_with_effect(
    bucket_locator: ArtifactLocator,
    *,
    profile: S17StrictProfile,
    effect: VerifiedRetirementEffect,
    expected_index: int | None,
    max_evaluated_at_us: int | None,
    label: str,
) -> VerifiedRetirementHourBucket:
    b_loc = _typed_locator(bucket_locator, field_name=f"{label}_locator", expected_type=RetirementHourBucket.SCHEMA)
    bucket = profile.model(b_loc, RetirementHourBucket, label=label)
    same_locator(bucket.locator(), b_loc, field_name=f"{label}.locator")
    profile.require_s16_signer(bucket, "monitoring_verifier", label=label)
    b_clk = authenticate_bound_clock(
        profile.s16_ctx(), bucket.clock_attestation_locator, bucket.evaluated_at_utc, label=label
    )
    if max_evaluated_at_us is not None and b_clk.timestamp_us > max_evaluated_at_us:
        raise ClosedValidationError(f"{label}.evaluated_at_utc: later than retirement_verification_record.completed_at_utc")
    for idx, hb in enumerate(bucket.monitor_heartbeats):
        authenticate_bound_clock(
            profile.s16_ctx(), hb.clock_attestation_locator, hb.heartbeat_at_utc, label=f"{label}.monitor_heartbeats[{idx}]"
        )
    _check_bucket_parity_and_slo(bucket, effect, expected_index=expected_index, label=label)
    return VerifiedRetirementHourBucket(
        bucket=bucket,
        bucket_locator=b_loc,
        result=effect.result,
        result_locator=effect.result_locator,
        slo_ok=True,
        clock_lower_us=b_clk.lower_us,
        clock_upper_us=b_clk.upper_us,
    )


def verify_retirement_hour_bucket(
    bucket_locator: ArtifactLocator,
    *,
    profile: S17StrictProfile,
    retirement_effect_proof_locator: ArtifactLocator,
) -> VerifiedRetirementHourBucket:
    """Verify one signed ``retirement_hour_bucket/v1`` against its retirement effect, clocks, and SLO."""
    checked_profile = _require_strict_profile(profile)
    effect = verify_retirement_effect(retirement_effect_proof_locator, profile=checked_profile)
    return _verify_bucket_with_effect(
        bucket_locator,
        profile=checked_profile,
        effect=effect,
        expected_index=None,
        max_evaluated_at_us=None,
        label=_LABEL_BUCKET,
    )


def _check_verification_record_parity(
    record: RetirementVerificationRecord, effect: VerifiedRetirementEffect, rec_clk: BoundClock
) -> None:
    t_eff = effect.result.effective_retirement_at_utc
    exp_end = compute_retirement_coverage_end_utc(t_eff)
    for name, obs, exp in (
        ("migration_run_context_locator", record.migration_run_context_locator, effect.result.migration_run_context_locator),
        ("retirement_execution_result_locator", record.retirement_execution_result_locator, effect.result_locator),
        ("legacy_read_endpoint_inventory_locator", record.legacy_read_endpoint_inventory_locator, effect.inventory.inventory_locator),
    ):
        same_locator(obs, exp, field_name=f"{_LABEL_RECORD}.{name}")
    for name, obs, exp in (
        ("retirement_execution_result_digest", record.retirement_execution_result_digest, effect.result_locator.content_digest),
        ("legacy_read_endpoint_inventory_digest", record.legacy_read_endpoint_inventory_digest, effect.inventory.inventory_locator.content_digest),
        ("effective_retirement_at_utc", record.effective_retirement_at_utc, t_eff),
        ("coverage_start_at_utc", record.coverage_start_at_utc, t_eff),
        ("coverage_end_at_utc", record.coverage_end_at_utc, exp_end),
        ("gap_count", record.gap_count, RETIREMENT_REQUIRED_GAP_COUNT),
        ("bucket_count", record.bucket_count, RETIREMENT_BUCKET_COUNT),
    ):
        require_equal(obs, exp, field_name=f"{_LABEL_RECORD}.{name}")
    if rec_clk.timestamp_us < _ts_us(exp_end, field_name=f"{_LABEL_RECORD}.coverage_end_at_utc"):
        raise ClosedValidationError(f"{_LABEL_RECORD}.completed_at_utc: precedes coverage_end_at_utc")


def _check_store_bucket_ref(
    profile: S17StrictProfile,
    ref: str,
    effect: VerifiedRetirementEffect,
    res_jcs: bytes,
    res_ref_bytes: bytes,
    selected_jcs: frozenset[bytes],
) -> None:
    raw = profile.store.get_bytes(ref)
    if not raw.lstrip().startswith(b"{"):
        return
    try:
        doc = loads_strict_json(raw)
    except (ClosedValidationError, UnicodeDecodeError, ValueError) as exc:
        if RetirementHourBucket.SCHEMA.encode("utf-8") in raw and res_ref_bytes in raw:
            raise ClosedValidationError(
                f"{_LABEL_RECORD}: malformed unselected retirement_hour_bucket JSON at {ref}"
            ) from exc
        return
    if not isinstance(doc, Mapping) or doc.get("$schema") != RetirementHourBucket.SCHEMA:
        return
    dr = doc.get("retirement_execution_result_locator")
    if isinstance(dr, Mapping) and canonicalize_jcs(dr) == res_jcs:
        cand_loc = ArtifactLocator.for_canonical_bytes(RetirementHourBucket.SCHEMA, raw)
        if canonicalize_jcs(cand_loc.to_dict()) not in selected_jcs:
            _verify_bucket_with_effect(
                cand_loc,
                profile=profile,
                effect=effect,
                expected_index=None,
                max_evaluated_at_us=None,
                label=f"store_bucket[{ref}]",
            )


def _scan_unselected_retirement_buckets(
    profile: S17StrictProfile, record: RetirementVerificationRecord, effect: VerifiedRetirementEffect
) -> None:
    iter_fn = getattr(profile.store, "iter_object_refs", None)
    if not callable(iter_fn):
        raise ClosedValidationError(f"{_LABEL_RECORD}: store must support iter_object_refs()")
    selected_jcs = frozenset(canonicalize_jcs(loc.to_dict()) for loc in record.bucket_locators)
    res_jcs = canonicalize_jcs(record.retirement_execution_result_locator.to_dict())
    res_ref_bytes = record.retirement_execution_result_locator.object_ref.encode("utf-8")
    for ref in iter_fn():
        _check_store_bucket_ref(profile, ref, effect, res_jcs, res_ref_bytes, selected_jcs)


def verify_retirement_verification_record(
    record_locator: ArtifactLocator, *, profile: S17StrictProfile
) -> VerifiedRetirementVerification:
    """Verify ``retirement_verification_record/v1`` across 168 contiguous buckets and unselected store scan."""
    checked_profile = _require_strict_profile(profile)
    rec_loc = _typed_locator(record_locator, field_name="record_locator", expected_type=RetirementVerificationRecord.SCHEMA)
    record = checked_profile.model(rec_loc, RetirementVerificationRecord, label=_LABEL_RECORD)
    same_locator(record.locator(), rec_loc, field_name=f"{_LABEL_RECORD}.locator")
    checked_profile.require_s17_signer(record, "retirement_verifier", label=_LABEL_RECORD)
    rec_clk = authenticate_bound_clock(
        checked_profile.s16_ctx(), record.clock_attestation_locator, record.completed_at_utc, label=_LABEL_RECORD
    )
    effect = verify_retirement_effect(record.retirement_effect_proof_locator, profile=checked_profile)
    _check_verification_record_parity(record, effect, rec_clk)
    for idx, b_loc in enumerate(record.bucket_locators):
        _verify_bucket_with_effect(
            b_loc,
            profile=checked_profile,
            effect=effect,
            expected_index=idx,
            max_evaluated_at_us=rec_clk.timestamp_us,
            label=f"{_LABEL_RECORD}.bucket[{idx}]",
        )
    _scan_unselected_retirement_buckets(checked_profile, record, effect)
    return VerifiedRetirementVerification(
        record=record,
        record_locator=rec_loc,
        effect=effect,
        bucket_count_verified=RETIREMENT_BUCKET_COUNT,
        clock_lower_us=rec_clk.lower_us,
        clock_upper_us=rec_clk.upper_us,
    )


__all__ = [
    "VerifiedRetirementEffect",
    "VerifiedRetirementHourBucket",
    "VerifiedRetirementVerification",
    "verify_retirement_effect",
    "verify_retirement_hour_bucket",
    "verify_retirement_verification_record",
]
