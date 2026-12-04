"""Store-backed post-cutover 336-hour stabilization verifiers (S16 Wave 2A; ADR-0001 §§11.3, 12.3, 12.7).

Every bucket's P1 signature, role pin, four authenticated clocks, byte-for-byte cutover identity continuity,
exact relative 1-hour interval boundaries, and integer SLO (< 0.001%) are independently verified; no self-reported
PASS / slo_met / gap_count label is trusted without recomputation. Rejections raise ``ClosedValidationError``.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeVar

from smart_ads.application.gate3_verification import authenticate_clock_attestation, verify_clock_monotonicity
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _check_store_and_verifier, _load_verified_p1_dict, _load_verified_p1_model, _ts_us
from smart_ads.application.rollback_drill_checks import BoundClock, authenticate_bound_clock, require_equal, same_locator
from smart_ads.contracts.effects import EffectProof, _typed_locator
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.gate4_cutover import CutoverExecutionResult, validate_cutover_target_subject
from smart_ads.contracts.incident_rollback import INCIDENT_ROLLBACK_ACTION, IncidentRollbackReceipt, IncidentRollbackResult
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, validate_ed25519_key_id
from smart_ads.contracts.stabilization import (
    STABILIZATION_BUCKET_COUNT,
    StabilizationHourBucket,
    StabilizationPeriodCompletionRecord,
    compute_stabilization_bucket_window,
    compute_stabilization_coverage_end_utc,
    is_error_rate_below_slo,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_T = TypeVar("_T")

S16_STABILIZATION_ROLE_KEYS: Final[tuple[str, ...]] = (
    "cutover_authorizer", "reservation_service", "cutover_executor", "consumption_ledger",
    "readiness_builder", "monitoring_verifier", "stabilization_verifier",
)
_CUTOVER_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (
    ("authorization", "cutover_authorizer"), ("reservation", "reservation_service"),
    ("execution", "cutover_executor"), ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"),
)
_BUCKET_IDENTITY_FIELDS: Final[tuple[str, ...]] = (
    "migration_run_context_locator", "tripartite_cutover_digest", "consumer_feature_flag_contract_locator",
    "ibvi_ads_delegation_contract_locator", "flag_key", "routing_target", "effective_cutover_at_utc",
)


@dataclass(frozen=True, slots=True)
class VerifiedStabilizationBucket:
    """`stabilization_hour_bucket/v1` verified against its cutover identity, 4 clocks and SLO."""
    bucket: StabilizationHourBucket
    bucket_locator: ArtifactLocator
    cutover_result: CutoverExecutionResult
    cutover_result_locator: ArtifactLocator
    cutover_effect_proof_locator: ArtifactLocator
    slo_ok: bool
    identity_ok: bool
    clock_lower_us: int
    clock_upper_us: int
    role_keys_pinned: bool


@dataclass(frozen=True, slots=True)
class VerifiedStabilizationCompletion:
    """`stabilization_period_completion_record/v1` verified across all 336 contiguous relative buckets."""
    record: StabilizationPeriodCompletionRecord
    record_locator: ArtifactLocator
    cutover_result: CutoverExecutionResult
    cutover_result_locator: ArtifactLocator
    cutover_effect_proof_locator: ArtifactLocator
    bucket_count_verified: int
    clock_lower_us: int
    clock_upper_us: int
    role_keys_pinned: bool


@dataclass(frozen=True, slots=True)
class _S16CheckContext:
    store: CellObjectStorePort
    verifier: P1SignatureVerifierPort | None
    require_signed: bool
    allow_unpinned: bool
    role_key_ids: Mapping[str, str] | None
    clock_key_id: str | None

    def model(self, locator: object, cls: type[_T], *, label: str) -> _T:
        checked = _typed_locator(locator, field_name=label, expected_type=cls.SCHEMA)  # type: ignore[attr-defined]
        return _load_verified_p1_model(self.store, checked, cls, signature_verifier=self.verifier,
                                       require_signed=self.require_signed, label=label)

    def load_dict(self, locator: object, schema: str, core_keys: frozenset[str] | None, *, label: str) -> dict[str, Any]:
        checked = _typed_locator(locator, field_name=label, expected_type=schema)
        return _load_verified_p1_dict(self.store, checked, expected_schema=schema, core_keys=core_keys,
                                      signature_verifier=self.verifier, require_signed=self.require_signed, label=label)

    def require_signer(self, record: Any, role: str, *, label: str) -> None:
        integrity = getattr(record, "integrity", None)
        if self.role_key_ids is not None and (integrity is None or integrity.key_id != self.role_key_ids[role]):
            raise ClosedValidationError(f"{label}.integrity.key_id: does not match role_key_ids[{role!r}]")

    def require_dict_signer(self, record: Mapping[str, Any], role: str, *, label: str) -> None:
        raw = record.get("integrity")
        integ = None if raw is None else P1Integrity.from_dict(raw, require_signed=False)
        if self.role_key_ids is not None and (integ is None or integ.key_id != self.role_key_ids[role]):
            raise ClosedValidationError(f"{label}.integrity.key_id: does not match role_key_ids[{role!r}]")

    def effect_keys(self, mapping: tuple[tuple[str, str], ...]) -> Mapping[str, str] | None:
        return None if self.role_key_ids is None else MappingProxyType({slot: self.role_key_ids[role] for slot, role in mapping})


def _make_s16_context(
    *, store: object, signature_verifier: object, require_signed: object, role_key_ids: object,
    allow_unpinned: object, expected_clock_key_id: object, required_roles: Iterable[str],
) -> _S16CheckContext:
    checked_store, checked_ver, checked_req = _check_store_and_verifier(store, signature_verifier, require_signed)
    if type(allow_unpinned) is not bool:
        raise ClosedValidationError("allow_unpinned: expected bool")
    required = tuple(required_roles)
    roles: Mapping[str, str] | None = None
    if role_key_ids is None:
        if checked_req and not allow_unpinned:
            raise ClosedValidationError("role_key_ids: required when require_signed=True and allow_unpinned=False")
    else:
        if not isinstance(role_key_ids, Mapping):
            raise ClosedValidationError("role_key_ids: expected mapping of role -> key id")
        if set(role_key_ids) != set(required):
            raise ClosedValidationError(f"role_key_ids: must pin exactly the {len(required)} roles {list(required)!r}")
        checked = {r: validate_ed25519_key_id(role_key_ids[r], field_name=f"role_key_ids[{r!r}]") for r in required}
        if len(set(checked.values())) != len(required):
            raise ClosedValidationError(f"role_key_ids: all {len(required)} role key ids must be pairwise distinct")
        roles = MappingProxyType(checked)
    clock_key: str | None = None
    if expected_clock_key_id is None:
        if checked_req and not allow_unpinned:
            raise ClosedValidationError("expected_clock_key_id: required when require_signed=True and allow_unpinned=False")
    else:
        clock_key = validate_ed25519_key_id(expected_clock_key_id, field_name="expected_clock_key_id")
        if roles is not None and clock_key in set(roles.values()):
            raise ClosedValidationError("expected_clock_key_id: must be distinct from role_key_ids")
    return _S16CheckContext(checked_store, checked_ver, checked_req, allow_unpinned, roles, clock_key)


def _verify_outer_clock(ctx: _S16CheckContext, clock: object, previous_clock: object) -> tuple[int, int] | None:
    if clock is None:
        if previous_clock is not None:
            raise ClosedValidationError("previous_clock: requires clock")
        return None
    sig: dict[str, Any] = {"store": ctx.store, "signature_verifier": ctx.verifier, "require_signed": ctx.require_signed}
    current = authenticate_clock_attestation(clock, field_name="clock", **sig)
    if ctx.clock_key_id is not None and (current.integrity is None or current.integrity.key_id != ctx.clock_key_id):
        raise ClosedValidationError("clock.integrity.key_id: does not match expected_clock_key_id")
    if previous_clock is not None:
        verify_clock_monotonicity(authenticate_clock_attestation(previous_clock, field_name="previous_clock", **sig), current)
    return current.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)


def _same_val(observed: object, expected: object, *, field_name: str) -> None:
    if isinstance(expected, ArtifactLocator):
        same_locator(_typed_locator(observed, field_name=field_name), expected, field_name=field_name)
    else:
        require_equal(observed, expected, field_name=field_name)


def _verify_cutover_chain(
    ctx: _S16CheckContext, cutover_proof_locator: object, cutover_result_locator: object | None, *, label: str,
) -> tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator, dict[str, Any], dict[str, Any]]:
    proof_loc = _typed_locator(cutover_proof_locator, field_name=f"{label}.cutover_effect_proof_locator", expected_type=EffectProof.SCHEMA)
    if cutover_result_locator is not None:
        res_loc = _typed_locator(cutover_result_locator, field_name=f"{label}.cutover_execution_result_locator", expected_type=CutoverExecutionResult.SCHEMA)
    else:
        ep = ctx.load_dict(proof_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label="cutover_effect_proof")
        res_loc = _typed_locator(ArtifactLocator.from_dict(ep["action_result_locator"], expected_type=CutoverExecutionResult.SCHEMA),
                                 field_name="cutover_effect_proof.action_result_locator", expected_type=CutoverExecutionResult.SCHEMA)
    cutover = ctx.model(res_loc, CutoverExecutionResult, label="cutover_execution_result")
    same_locator(cutover.locator(), res_loc, field_name="cutover_execution_result.locator")
    ctx.require_signer(cutover, "cutover_executor", label="cutover_execution_result")
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=proof_loc, expected_action="cutover_execution", expected_dag_slot="cutover_effect_proof",
        expected_result_schema=CutoverExecutionResult.SCHEMA, expected_result_locator=res_loc,
        subject_validator=lambda subj: validate_cutover_target_subject(subj, cutover),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(_CUTOVER_EFFECT_ROLES),
        allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=None,
    )
    return cutover, res_loc, proof_loc, proof, auth


def _bucket_parity_issues(bucket: StabilizationHourBucket, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator) -> list[str]:
    issues: list[str] = []
    if canonicalize_jcs(bucket.cutover_execution_result_locator.to_dict()) != canonicalize_jcs(cut_loc.to_dict()):
        issues.append("cutover_execution_result_locator")
    if bucket.cutover_execution_result_digest != cut_loc.content_digest:
        issues.append("cutover_execution_result_digest")
    for name in _BUCKET_IDENTITY_FIELDS:
        obs, exp = getattr(bucket, name), getattr(cutover, name)
        if isinstance(exp, ArtifactLocator):
            if canonicalize_jcs(obs.to_dict()) != canonicalize_jcs(exp.to_dict()):
                issues.append(name)
        elif obs != exp:
            issues.append(name)
    for idx, obs in enumerate(bucket.flag_routing_evidence):
        if obs.observed_flag_key != cutover.flag_key or obs.observed_routing_target != cutover.routing_target:
            issues.append(f"flag_routing_evidence[{idx}]")
    return issues


def _recompute_bucket_slo_and_parity(bucket: StabilizationHourBucket, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator) -> tuple[bool, list[str]]:
    issues = _bucket_parity_issues(bucket, cutover, cut_loc)
    slo_ok = (
        bucket.slo_met is True
        and is_error_rate_below_slo(bucket.error_count, bucket.gateway_query_count)
        and bucket.monitor_heartbeat.healthy is True
        and all(
            o.observed_flag_enabled is True and o.observed_flag_key == bucket.flag_key == cutover.flag_key
            and o.observed_routing_target == bucket.routing_target == cutover.routing_target
            for o in bucket.flag_routing_evidence
        )
    )
    return slo_ok, issues


def _verify_bucket_in_context(
    ctx: _S16CheckContext, bucket_locator: object, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator, *,
    expected_index: int | None, outer_upper_us: int | None, max_eval_us: int | None, require_healthy: bool, label: str,
) -> tuple[StabilizationHourBucket, ArtifactLocator, BoundClock, bool, bool]:
    b_loc = _typed_locator(bucket_locator, field_name=f"{label}_locator", expected_type=StabilizationHourBucket.SCHEMA)
    bucket = ctx.model(b_loc, StabilizationHourBucket, label=label)
    same_locator(bucket.locator(), b_loc, field_name=f"{label}.locator")
    ctx.require_signer(bucket, "monitoring_verifier", label=label)
    b_clk = authenticate_bound_clock(ctx, bucket.clock_attestation_locator, bucket.evaluated_at_utc, label=label)  # type: ignore[arg-type]
    if outer_upper_us is not None and b_clk.timestamp_us > outer_upper_us:
        raise ClosedValidationError(f"{label}.evaluated_at_utc: later than caller clock upper bound")
    if max_eval_us is not None and b_clk.timestamp_us > max_eval_us:
        raise ClosedValidationError(f"{label}.evaluated_at_utc: later than max bound")
    for idx, obs in enumerate(bucket.flag_routing_evidence):
        authenticate_bound_clock(ctx, obs.clock_attestation_locator, obs.observed_at_utc, label=f"{label}.flag_routing_evidence[{idx}]")  # type: ignore[arg-type]
    hb = bucket.monitor_heartbeat
    authenticate_bound_clock(ctx, hb.clock_attestation_locator, hb.heartbeat_at_utc, label=f"{label}.monitor_heartbeat")  # type: ignore[arg-type]
    if expected_index is not None:
        require_equal(bucket.bucket_index, expected_index, field_name=f"{label}.bucket_index")
        exp_start, exp_end = compute_stabilization_bucket_window(cutover.effective_cutover_at_utc, expected_index)
        require_equal(bucket.bucket_start_at_utc, exp_start, field_name=f"{label}.bucket_start_at_utc")
        require_equal(bucket.bucket_end_at_utc, exp_end, field_name=f"{label}.bucket_end_at_utc")
    slo_ok, parity_issues = _recompute_bucket_slo_and_parity(bucket, cutover, cut_loc)
    identity_ok = not parity_issues
    if require_healthy and not identity_ok:
        raise ClosedValidationError(f"{label}: cutover identity mismatch in {parity_issues!r}")
    if require_healthy and not slo_ok:
        raise ClosedValidationError(f"{label}: recomputed stabilization SLO failed")
    return bucket, b_loc, b_clk, slo_ok, identity_ok


def verify_stabilization_hour_bucket(
    *, store: CellObjectStorePort, bucket_locator: ArtifactLocator, cutover_effect_proof_locator: ArtifactLocator,
    cutover_execution_result_locator: ArtifactLocator | None = None, clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None, role_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None, require_healthy: bool = True,
) -> VerifiedStabilizationBucket:
    """Verify one `stabilization_hour_bucket/v1` against its cutover identity, 4 clocks and SLO."""
    if type(require_healthy) is not bool:
        raise ClosedValidationError("require_healthy: expected bool")
    ctx = _make_s16_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids,
        allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id, required_roles=S16_STABILIZATION_ROLE_KEYS,
    )
    bounds = _verify_outer_clock(ctx, clock, previous_clock)
    cutover, cut_loc, proof_loc, _, _ = _verify_cutover_chain(
        ctx, cutover_effect_proof_locator, cutover_execution_result_locator, label="stabilization_hour_bucket"
    )
    bucket, b_loc, b_clk, slo_ok, identity_ok = _verify_bucket_in_context(
        ctx, bucket_locator, cutover, cut_loc, expected_index=None,
        outer_upper_us=None if bounds is None else bounds[1], max_eval_us=None,
        require_healthy=require_healthy, label="stabilization_hour_bucket",
    )
    return VerifiedStabilizationBucket(
        bucket, b_loc, cutover, cut_loc, proof_loc, slo_ok, identity_ok,
        b_clk.lower_us, b_clk.upper_us, ctx.role_key_ids is not None,
    )


def _check_no_incident_rollback(
    ctx: _S16CheckContext, observed: object, run_loc: ArtifactLocator, cut_loc: ArtifactLocator, window: tuple[int, int],
) -> None:
    if isinstance(observed, (str, bytes, Mapping)) or not isinstance(observed, Sequence):
        raise ClosedValidationError("observed_incident_rollback_locators: expected sequence of ArtifactLocator")
    start_us, end_us = window
    for idx, item in enumerate(observed):
        loc = _typed_locator(item, field_name=f"observed_incident_rollback_locators[{idx}]")
        if loc.artifact_type == EffectProof.SCHEMA:
            ep = ctx.load_dict(loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=f"observed_incident[{idx}]")
            require_equal(ep["action"], INCIDENT_ROLLBACK_ACTION, field_name=f"observed_incident[{idx}].action")
            res = ctx.model(ArtifactLocator.from_dict(ep["action_result_locator"], expected_type=IncidentRollbackResult.SCHEMA),
                            IncidentRollbackResult, label=f"observed_incident[{idx}].result")
            r_run, r_cut, r_ts = res.migration_run_context_locator, res.cutover_execution_result_locator, res.effective_legacy_path_transition_at_utc
        elif loc.artifact_type == IncidentRollbackResult.SCHEMA:
            res = ctx.model(loc, IncidentRollbackResult, label=f"observed_incident[{idx}]")
            r_run, r_cut, r_ts = res.migration_run_context_locator, res.cutover_execution_result_locator, res.effective_legacy_path_transition_at_utc
        elif loc.artifact_type == IncidentRollbackReceipt.SCHEMA:
            rcpt = ctx.model(loc, IncidentRollbackReceipt, label=f"observed_incident[{idx}]")
            r_run, r_cut, r_ts = rcpt.migration_run_context_locator, rcpt.cutover_execution_result_locator, rcpt.effective_legacy_path_transition_at_utc
        else:
            raise ClosedValidationError(f"observed_incident_rollback_locators[{idx}]: unsupported schema {loc.artifact_type!r}")
        if canonicalize_jcs(r_run.to_dict()) != canonicalize_jcs(run_loc.to_dict()):
            continue
        t_us = _ts_us(r_ts, field_name=f"observed_incident[{idx}].effective_legacy_path_transition_at_utc")
        if canonicalize_jcs(r_cut.to_dict()) == canonicalize_jcs(cut_loc.to_dict()) or start_us <= t_us <= end_us:
            raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected at observed[{idx}]")


def verify_stabilization_period_completion(
    *, store: CellObjectStorePort, completion_locator: ArtifactLocator,
    cutover_effect_proof_locator: ArtifactLocator | None = None,
    observed_incident_rollback_locators: Sequence[ArtifactLocator] = (), clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None, role_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None,
) -> VerifiedStabilizationCompletion:
    """Verify `stabilization_period_completion_record/v1` across all 336 contiguous buckets and zero incident rollbacks."""
    ctx = _make_s16_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids,
        allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id, required_roles=S16_STABILIZATION_ROLE_KEYS,
    )
    bounds = _verify_outer_clock(ctx, clock, previous_clock)
    rec_loc = _typed_locator(completion_locator, field_name="completion_locator", expected_type=StabilizationPeriodCompletionRecord.SCHEMA)
    record = ctx.model(rec_loc, StabilizationPeriodCompletionRecord, label="stabilization_period_completion_record")
    same_locator(record.locator(), rec_loc, field_name="stabilization_period_completion_record.locator")
    ctx.require_signer(record, "stabilization_verifier", label="stabilization_period_completion_record")
    if cutover_effect_proof_locator is not None:
        same_locator(record.cutover_effect_proof_locator, _typed_locator(cutover_effect_proof_locator, field_name="cutover_effect_proof_locator", expected_type=EffectProof.SCHEMA),
                     field_name="cutover_effect_proof_locator")
    rec_clk = authenticate_bound_clock(ctx, record.clock_attestation_locator, record.completed_at_utc, label="stabilization_period_completion_record")  # type: ignore[arg-type]
    if bounds is not None and rec_clk.timestamp_us > bounds[1]:
        raise ClosedValidationError("stabilization_period_completion_record.completed_at_utc: later than caller clock upper bound")
    cutover, cut_loc, proof_loc, _, _ = _verify_cutover_chain(
        ctx, record.cutover_effect_proof_locator, record.cutover_execution_result_locator, label="stabilization_period_completion_record"
    )
    for name in _BUCKET_IDENTITY_FIELDS:
        _same_val(getattr(record, name), getattr(cutover, name), field_name=f"stabilization_period_completion_record.{name}")
    require_equal(record.coverage_start_at_utc, cutover.effective_cutover_at_utc, field_name="stabilization_period_completion_record.coverage_start_at_utc")
    require_equal(record.coverage_end_at_utc, compute_stabilization_coverage_end_utc(cutover.effective_cutover_at_utc),
                  field_name="stabilization_period_completion_record.coverage_end_at_utc")
    for idx, b_loc in enumerate(record.bucket_locators):
        _verify_bucket_in_context(
            ctx, b_loc, cutover, cut_loc, expected_index=idx,
            outer_upper_us=None if bounds is None else bounds[1], max_eval_us=rec_clk.timestamp_us,
            require_healthy=True, label=f"stabilization_period_completion_record.bucket[{idx}]",
        )
    window = (_ts_us(record.coverage_start_at_utc, field_name="coverage_start_at_utc"),
              _ts_us(record.coverage_end_at_utc, field_name="coverage_end_at_utc"))
    _check_no_incident_rollback(ctx, observed_incident_rollback_locators, cutover.migration_run_context_locator, cut_loc, window)
    return VerifiedStabilizationCompletion(
        record, rec_loc, cutover, cut_loc, proof_loc, STABILIZATION_BUCKET_COUNT,
        rec_clk.lower_us, rec_clk.upper_us, ctx.role_key_ids is not None,
    )


__all__ = [
    "S16_STABILIZATION_ROLE_KEYS",
    "VerifiedStabilizationBucket",
    "VerifiedStabilizationCompletion",
    "verify_stabilization_hour_bucket",
    "verify_stabilization_period_completion",
]
