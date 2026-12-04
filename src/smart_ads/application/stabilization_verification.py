"""Store-backed post-cutover 336-hour stabilization verifiers (S16 Wave 2A; ADR-0001 §§11.3, 12.3, 12.7)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeVar

from smart_ads.application.gate3_verification import MAXIMUM_CLOCK_UNCERTAINTY_MS, verify_clock_monotonicity
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _check_store_and_verifier, _load_verified_p1_dict, _load_verified_p1_model, _ts_us
from smart_ads.application.readiness_attestation_verification import chain_record, outer_clock_bounds, verify_gate4_readiness_predecessors, verify_s16_cutover_readback
from smart_ads.application.readiness_manifest_slots import check_s15_role_map, require_exact_predecessors, verify_live_certification_head_chain
from smart_ads.application.rollback_drill_checks import BoundClock, authenticate_bound_clock, require_equal, same_locator
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, _typed_locator
from smart_ads.contracts.gate4_cutover import CutoverExecutionResult, CutoverTarget, Gate4FreshnessProfile, Gate4VerificationRecord, compute_gate4_valid_until_utc, validate_cutover_target_subject
from smart_ads.contracts.incident_rollback import INCIDENT_ROLLBACK_ACTION, IncidentRollbackReceipt, IncidentRollbackResult
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, loads_strict_json, p1_content_digest
from smart_ads.contracts.readiness_manifest import MigrationManifest
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping, validate_ed25519_key_id
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA
from smart_ads.contracts.stabilization import STABILIZATION_BUCKET_COUNT, StabilizationHourBucket, StabilizationPeriodCompletionRecord, compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc, is_error_rate_below_slo
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort

_T = TypeVar("_T")
S16_STABILIZATION_ROLE_KEYS: Final[tuple[str, ...]] = (
    "cutover_authorizer", "reservation_service", "cutover_executor", "consumption_ledger", "readiness_builder", "readiness_validator",
    "readiness_authorizer", "readiness_attestation_executor", "readiness_attestor", "deployment_verifier", "workload_identity_verifier",
    "delivery_decision_owner", "registry_publisher", "gate4_policy_owner", "gate4_verifier", "certification_head_service",
    "certification_transition_authority", "protected_release_verifier", "monitoring_verifier", "stabilization_verifier",
    "hermes_deployment_surface_verifier", "consumer_routing_verifier")
_CERT_CORE_KEYS: Final[frozenset[str]] = frozenset("$schema migration_run_context_locator transition_locator certified_fingerprint_digest issued_at_utc valid_until_utc".split())
_CUTOVER_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (("authorization", "cutover_authorizer"), ("reservation", "reservation_service"), ("execution", "cutover_executor"), ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"))
_CUTOVER_PREDECESSOR_TYPES: Final[tuple[str, ...]] = ("smart_ads/migration_manifest/v1", "smart_ads/manifest_validation_record/v1", "smart_ads/readiness_attestation/v1", EffectProof.SCHEMA, Gate4VerificationRecord.SCHEMA, "smart_ads/legacy_seam_release/v1")
_G4_TARGET_PARITY: Final[tuple[str, ...]] = ("migration_run_context_locator", "manifest_locator", "manifest_digest", "manifest_validation_record_locator", "readiness_attestation_locator", "readiness_attestation_effect_proof_locator", "legacy_seam_release_locator", "live_certification_head_locator", "live_certification_head_epoch", "live_certification_head_digest", "certified_fingerprint_digest", "live_certification_certificate_locator")
_BUCKET_IDENTITY_FIELDS: Final[tuple[str, ...]] = ("migration_run_context_locator", "tripartite_cutover_digest", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "flag_key", "routing_target", "effective_cutover_at_utc")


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
class S16CheckContext:
    """Validated store, signature verifier, role pins and clock pin shared across S16 checks."""
    store: CellObjectStorePort
    verifier: P1SignatureVerifierPort | None
    require_signed: bool
    allow_unpinned: bool
    role_key_ids: Mapping[str, str] | None
    clock_key_id: str | None
    parquet_codec: ParquetLandingCodecPort | None = None
    rollback_role_key_ids: Mapping[str, str] | None = None
    shadow_operator_key_ids: Mapping[str, str] | None = None
    shadow_effect_key_ids: Mapping[str, str] | None = None
    cert_7b_role_key_ids: Mapping[str, str] | None = None

    def model(self, locator: object, cls: type[_T], *, label: str) -> _T:
        return _load_verified_p1_model(self.store, _typed_locator(locator, field_name=label, expected_type=cls.SCHEMA), cls, signature_verifier=self.verifier, require_signed=self.require_signed, label=label)  # type: ignore[attr-defined]

    def load_dict(self, locator: object, schema: str, core_keys: frozenset[str] | None, *, label: str) -> dict[str, Any]:
        return _load_verified_p1_dict(self.store, _typed_locator(locator, field_name=label, expected_type=schema), expected_schema=schema, core_keys=core_keys, signature_verifier=self.verifier, require_signed=self.require_signed, label=label)

    def _pinned(self, integ: P1Integrity | None, role: str, *, label: str, pins: str = "role_key_ids") -> None:
        keys = getattr(self, pins)
        if keys is not None and (integ is None or integ.key_id != keys[role]):
            raise ClosedValidationError(f"{label}.integrity.key_id: does not match {pins}[{role!r}]")

    def require_signer(self, record: Any, role: str, *, label: str, pins: str = "role_key_ids") -> None:
        self._pinned(getattr(record, "integrity", None), role, label=label, pins=pins)

    def require_dict_signer(self, doc: Mapping[str, Any], role: str, *, label: str, pins: str = "role_key_ids") -> None:
        raw = doc.get("integrity")
        self._pinned(None if raw is None else P1Integrity.from_dict(raw, require_signed=self.require_signed), role, label=label, pins=pins)

    def effect_keys(self, mapping: tuple[tuple[str, str], ...]) -> Mapping[str, str] | None:
        return None if self.role_key_ids is None else MappingProxyType({slot: self.role_key_ids[role] for slot, role in mapping})


def make_s16_check_context(
    *, store: object, signature_verifier: object, require_signed: object, role_key_ids: object,
    allow_unpinned: object, expected_clock_key_id: object, required_roles: Iterable[str],
    rollback_role_key_ids: object = None, shadow_operator_key_ids: object = None, shadow_effect_key_ids: object = None, cert_7b_role_key_ids: object = None,
) -> S16CheckContext:
    checked_store, checked_ver, checked_req = _check_store_and_verifier(store, signature_verifier, require_signed)
    if type(allow_unpinned) is not bool:
        raise ClosedValidationError("allow_unpinned: expected bool")
    if role_key_ids is None and checked_req and not allow_unpinned:
        raise ClosedValidationError("role_key_ids: required when require_signed=True and allow_unpinned=False")
    maps = check_s15_role_map(role_key_ids, required_roles=required_roles, rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids, require_signed=checked_req, allow_unpinned=allow_unpinned, cert_7b_role_key_ids=cert_7b_role_key_ids)
    clock_key: str | None = None
    if expected_clock_key_id is None and checked_req and not allow_unpinned:
        raise ClosedValidationError("expected_clock_key_id: required when require_signed=True and allow_unpinned=False")
    if expected_clock_key_id is not None:
        clock_key = validate_ed25519_key_id(expected_clock_key_id, field_name="expected_clock_key_id")
        if maps.roles is not None and clock_key in set(maps.roles.values()):
            raise ClosedValidationError("expected_clock_key_id: must be distinct from role_key_ids")
    return S16CheckContext(checked_store, checked_ver, checked_req, allow_unpinned, maps.roles, clock_key, None, maps.rollback, maps.shadow_operator, maps.shadow_effect, maps.cert_7b)


def _same_val(observed: object, expected: object, *, field_name: str) -> None:
    same_locator(_typed_locator(observed, field_name=field_name), expected, field_name=field_name) if isinstance(expected, ArtifactLocator) else require_equal(observed, expected, field_name=field_name)


def _verify_g4_manifest(ctx: S16CheckContext, g4: Gate4VerificationRecord, target: CutoverTarget, g4_clk: BoundClock, cert_until_us: int, *, label: str) -> tuple[MigrationManifest, int]:
    m_lbl = f"{label}.manifest"
    manifest = ctx.model(g4.manifest_locator, MigrationManifest, label=m_lbl)
    same_locator(manifest.locator(), g4.manifest_locator, field_name=f"{m_lbl}.locator")
    ctx.require_signer(manifest, "readiness_builder", label=m_lbl)
    require_equal(p1_content_digest(manifest.to_dict()), g4.manifest_digest, field_name=f"{label}.manifest_digest")
    con, leg = manifest.tripartite_target.consumer_side, manifest.tripartite_target.legacy_side
    for attr, obs, exp in (
        ("migration_run_context_locator", manifest.migration_run_context_locator, g4.migration_run_context_locator),
        ("live_certification_head_locator", manifest.live_certification_head_locator, g4.live_certification_head_locator),
        ("live_certification_certificate_locator", manifest.slot_locator("live_certification_certificate"), g4.live_certification_certificate_locator),
        ("tripartite_equality_digest", manifest.tripartite_target.tripartite_digest, g4.tripartite_equality_digest),
        ("legacy_seam_release_locator", leg.legacy_seam_release_locator, g4.legacy_seam_release_locator),
        ("consumer_repository", con.repository, target.consumer_repository), ("consumer_commit_sha", con.commit_sha, target.consumer_commit_sha),
        ("consumer_feature_flag_contract_locator", con.feature_flag_contract_locator, target.consumer_feature_flag_contract_locator),
        ("ibvi_ads_delegation_contract_locator", con.ibvi_ads_delegation_contract_locator, target.ibvi_ads_delegation_contract_locator),
    ):
        _same_val(obs, exp, field_name=f"{m_lbl}.{attr}")
    gen_us = _ts_us(manifest.generated_at_utc, field_name=f"{m_lbl}.generated_at_utc")
    if gen_us > g4_clk.timestamp_us or gen_us >= cert_until_us:
        raise ClosedValidationError(f"{m_lbl}.generated_at_utc: after Gate-4 clock or not before certificate valid_until_utc")
    return manifest, gen_us


def _verify_g4_profile_and_cert(ctx: S16CheckContext, g4: Gate4VerificationRecord, g4_clk: BoundClock, target: CutoverTarget, *, label: str) -> tuple[tuple[int, int, int, int, int, int], int, MigrationManifest]:
    prof = ctx.model(g4.gate4_freshness_profile_locator, Gate4FreshnessProfile, label=f"{label}.profile")
    same_locator(prof.locator(), g4.gate4_freshness_profile_locator, field_name=f"{label}.profile.locator")
    ctx.require_signer(prof, "gate4_policy_owner", label=f"{label}.profile")
    p_issued, p_until = _ts_us(prof.issued_at_utc, field_name=f"{label}.profile.issued_at_utc"), _ts_us(prof.valid_until_utc, field_name=f"{label}.profile.valid_until_utc")
    if g4_clk.lower_us < p_issued or g4_clk.upper_us > p_until or g4_clk.uncertainty_ms > prof.maximum_clock_uncertainty_ms:
        raise ClosedValidationError(f"{label}.gate4: clock outside profile window or uncertainty limit")
    manifest, man_gen_us = _verify_g4_manifest(ctx, g4, target, g4_clk, _ts_us(target.live_certification_certificate_valid_until_utc, field_name=f"{label}.target.cert_valid_until_utc"), label=label)
    hb = verify_live_certification_head_chain(ctx, g4.live_certification_head_locator, expected_run=g4.migration_run_context_locator, expected_transition_loc=manifest.slot_locator("live_certification_transition"), expected_certificate_loc=g4.live_certification_certificate_locator, expected_selection_loc=manifest.slot_locator("gate3_selection"), expected_7b_loc=manifest.slot_locator("certification_7b"), expected_fingerprint=g4.certified_fingerprint_digest, resolved_state=None, expected_effect_proof_locs=(manifest.slot_locator("candidate_live_call_7b_effect_proof"), manifest.slot_locator("reference_live_call_7b_effect_proof")))  # type: ignore[arg-type]
    require_equal(hb.head_epoch, g4.live_certification_head_epoch, field_name=f"{label}.head.head_epoch")
    cert_doc = ctx.load_dict(g4.live_certification_certificate_locator, LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, _CERT_CORE_KEYS, label=f"{label}.cert")
    if g4_clk.lower_us < hb.certificate_issued_us or g4_clk.upper_us >= hb.certificate_valid_until_us or g4_clk.lower_us < hb.latest_us or hb.latest_us > man_gen_us:
        raise ClosedValidationError(f"{label}.cert: window or head publication chronology violated")
    require_equal(_ts_us(target.live_certification_certificate_valid_until_utc, field_name=f"{label}.target.cert_valid_until_utc"), hb.certificate_valid_until_us, field_name=f"{label}.cert_valid_until_utc")
    require_equal(g4.valid_until_utc, compute_gate4_valid_until_utc(g4.verified_at_utc, str(cert_doc["valid_until_utc"])), field_name=f"{label}.gate4.valid_until_utc")
    return (max(hb.certificate_issued_us, hb.latest_us), hb.certificate_valid_until_us, p_issued, p_until, prof.maximum_clock_uncertainty_ms, prof.maximum_cutover_dispatch_deadline_seconds), man_gen_us, manifest


def _verify_cutover_gate4(ctx: S16CheckContext, target: CutoverTarget, proof: Mapping[str, Any], auth: Mapping[str, Any], *, label: str) -> tuple[BoundClock, int, tuple[int, int, int, int, int, int], MigrationManifest]:
    expected_preds = (target.manifest_locator, target.manifest_validation_record_locator, target.readiness_attestation_locator, target.readiness_attestation_effect_proof_locator, target.gate4_verification_record_locator, target.legacy_seam_release_locator)
    if require_exact_predecessors(auth, expected_preds, label=f"{label}.cutover_authorization") != {canonicalize_jcs(loc.to_dict()) for loc in expected_preds}:
        raise ClosedValidationError(f"{label}.cutover_authorization.predecessor_locators: unexpected predecessor")
    g4 = ctx.model(target.gate4_verification_record_locator, Gate4VerificationRecord, label=f"{label}.gate4")
    same_locator(g4.locator(), target.gate4_verification_record_locator, field_name=f"{label}.gate4.locator")
    ctx.require_signer(g4, "gate4_verifier", label=f"{label}.gate4")
    g4_clk = authenticate_bound_clock(ctx, g4.clock_attestation_locator, g4.verified_at_utc, label=f"{label}.gate4")  # type: ignore[arg-type]
    for name in _G4_TARGET_PARITY:
        _same_val(getattr(target, name), getattr(g4, name), field_name=f"{label}.gate4.{name}")
    require_equal(target.tripartite_cutover_digest, g4.tripartite_equality_digest, field_name=f"{label}.tripartite_cutover_digest")
    require_equal(target.gate4_valid_until_utc, g4.valid_until_utc, field_name=f"{label}.gate4_valid_until_utc")
    pc, man_gen_us, manifest = _verify_g4_profile_and_cert(ctx, g4, g4_clk, target, label=label)
    verify_gate4_readiness_predecessors(ctx, g4, manifest, target, proof, auth, g4_clk.timestamp_us, man_gen_us, pc[1], label=f"{label}.readiness")
    return g4_clk, _ts_us(g4.valid_until_utc, field_name=f"{label}.gate4.valid_until_utc"), pc, manifest


def _verify_cutover_boundaries(
    ctx: S16CheckContext, cutover: CutoverExecutionResult, target: CutoverTarget,
    proof: Mapping[str, Any], auth: Mapping[str, Any], g4_bounds: tuple[BoundClock, int, tuple[int, int, int, int, int, int]], *, label: str,
) -> BoundClock:
    g4_clk, g4_until_us, (cert_issued_us, cert_until_us, prof_issued_us, prof_until_us, max_unc_ms, max_dispatch_s) = g4_bounds
    resv = chain_record(ctx, proof, "reservation_locator", AuthorizationReservationRecord, label="cutover_effect_proof")  # type: ignore[arg-type]
    exec_r = chain_record(ctx, proof, "execution_locator", ExecutionReceipt, label="cutover_effect_proof")  # type: ignore[arg-type]
    issued = _ts_us(auth["issued_at_utc"], field_name="cutover.authorization.issued_at_utc")
    reserved = _ts_us(resv["reserved_at_utc"], field_name="cutover.reservation.reserved_at_utc")
    if not g4_clk.timestamp_us <= issued <= reserved:
        raise ClosedValidationError(f"{label}: gate4.verified_at_utc <= cutover authorization.issued_at_utc <= reserved violated")
    if g4_clk.upper_us >= cert_until_us:
        raise ClosedValidationError(f"{label}: gate4 clock upper bound not before certificate valid_until_utc")
    res_clk = authenticate_bound_clock(ctx, cutover.reservation_clock_attestation_locator, resv["reserved_at_utc"], label=f"{label}.res_boundary")  # type: ignore[arg-type]
    if canonicalize_jcs(cutover.reservation_clock_attestation_locator.to_dict()) == canonicalize_jcs(cutover.pre_io_clock_attestation_locator.to_dict()):
        raise ClosedValidationError(f"{label}: pre_io_clock must differ from reservation_clock")
    pre_clk = authenticate_bound_clock(ctx, cutover.pre_io_clock_attestation_locator, cutover.effective_cutover_at_utc, label=f"{label}.pre_io_boundary")  # type: ignore[arg-type]
    if reserved > pre_clk.timestamp_us:
        raise ClosedValidationError(f"{label}: reservation.reserved_at_utc later than effective_cutover_at_utc")
    verify_clock_monotonicity(res_clk.clock, pre_clk.clock)
    if pre_clk.upper_us - res_clk.lower_us > max_dispatch_s * 1_000_000:
        raise ClosedValidationError(f"{label}: cutover dispatch deadline exceeded between reservation and pre_io clocks")
    for b_lbl, clk in (("reservation", res_clk), ("pre_io", pre_clk)):
        if clk.uncertainty_ms > max_unc_ms:
            raise ClosedValidationError(f"{label}.{b_lbl}: clock uncertainty exceeds gate4_freshness_profile maximum")
        if clk.lower_us < cert_issued_us or clk.lower_us < prof_issued_us:
            raise ClosedValidationError(f"{label}.{b_lbl}: clock lower bound precedes certificate or profile issued_at_utc")
        if clk.upper_us > prof_until_us or clk.upper_us > g4_until_us or clk.upper_us >= cert_until_us:
            raise ClosedValidationError(f"{label}.{b_lbl}: clock upper bound exceeds profile, gate4, or certificate valid_until_utc")
    for obs_h, obs_c in (
        (cutover.reservation_observed_head_locator, cutover.reservation_observed_certificate_locator),
        (cutover.pre_io_observed_head_locator, cutover.pre_io_observed_certificate_locator),
    ):
        same_locator(obs_h, cutover.live_certification_head_locator, field_name=f"{label}.observed_head")
        same_locator(obs_c, target.live_certification_certificate_locator, field_name=f"{label}.observed_cert")
    if pre_clk.timestamp_us > _ts_us(exec_r["executed_at_utc"], field_name="cutover.execution.executed_at_utc"):
        raise ClosedValidationError(f"{label}: effective_cutover_at_utc later than cutover execution.executed_at_utc")
    return pre_clk


def verify_s16_cutover_chain(
    ctx: S16CheckContext, cutover_proof_locator: object, cutover_result_locator: object | None, *,
    max_proof_verified_us: int | None = None, label: str,
) -> tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator, dict[str, Any], dict[str, Any], BoundClock]:
    proof_loc = _typed_locator(cutover_proof_locator, field_name=f"{label}.cutover_effect_proof_locator", expected_type=EffectProof.SCHEMA)
    if cutover_result_locator is not None:
        res_loc = _typed_locator(cutover_result_locator, field_name=f"{label}.cutover_execution_result_locator", expected_type=CutoverExecutionResult.SCHEMA)
    else:
        ep = ctx.load_dict(proof_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label="cutover_effect_proof")
        res_loc = _typed_locator(ArtifactLocator.from_dict(ep["action_result_locator"], expected_type=CutoverExecutionResult.SCHEMA), field_name="cutover_effect_proof.action_result_locator", expected_type=CutoverExecutionResult.SCHEMA)
    cutover = ctx.model(res_loc, CutoverExecutionResult, label="cutover_execution_result")
    same_locator(cutover.locator(), res_loc, field_name="cutover_execution_result.locator")
    ctx.require_signer(cutover, "cutover_executor", label="cutover_execution_result")
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=proof_loc, expected_action="cutover_execution", expected_dag_slot="cutover_effect_proof",
        expected_result_schema=CutoverExecutionResult.SCHEMA, expected_result_locator=res_loc, subject_validator=lambda subj: validate_cutover_target_subject(subj, cutover),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(_CUTOVER_EFFECT_ROLES),
        required_predecessor_types=_CUTOVER_PREDECESSOR_TYPES, allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=max_proof_verified_us)
    target = validate_cutover_target_subject(require_mapping(auth["subject"], label="cutover_effect_proof.authorization.subject"), cutover)
    g4_clk, g4_until_us, pc, manifest = _verify_cutover_gate4(ctx, target, proof, auth, label=label)
    pre_clk = _verify_cutover_boundaries(ctx, cutover, target, proof, auth, (g4_clk, g4_until_us, pc), label=label)
    verify_s16_cutover_readback(ctx, cutover, manifest, pre_clk, label=label)
    return cutover, res_loc, proof_loc, proof, auth, pre_clk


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
    slo_ok = (bucket.slo_met is True and is_error_rate_below_slo(bucket.error_count, bucket.gateway_query_count) and bucket.monitor_heartbeat.healthy is True and all(
        o.observed_flag_enabled is True and o.observed_flag_key == bucket.flag_key == cutover.flag_key and o.observed_routing_target == bucket.routing_target == cutover.routing_target
        for o in bucket.flag_routing_evidence))
    return slo_ok, issues


def _load_bucket_clock(ctx: S16CheckContext, bucket_locator: object, *, outer_upper_us: int | None, max_eval_us: int | None, label: str) -> tuple[StabilizationHourBucket, ArtifactLocator, BoundClock]:
    b_loc = _typed_locator(bucket_locator, field_name=f"{label}_locator", expected_type=StabilizationHourBucket.SCHEMA)
    bucket = ctx.model(b_loc, StabilizationHourBucket, label=label)
    same_locator(bucket.locator(), b_loc, field_name=f"{label}.locator")
    ctx.require_signer(bucket, "monitoring_verifier", label=label)
    b_clk = authenticate_bound_clock(ctx, bucket.clock_attestation_locator, bucket.evaluated_at_utc, label=label)  # type: ignore[arg-type]
    if outer_upper_us is not None and b_clk.timestamp_us > outer_upper_us:
        raise ClosedValidationError(f"{label}.evaluated_at_utc: later than caller clock upper bound")
    if max_eval_us is not None and b_clk.timestamp_us > max_eval_us:
        raise ClosedValidationError(f"{label}.evaluated_at_utc: later than max bound")
    return bucket, b_loc, b_clk


def verify_bucket_in_context(
    ctx: S16CheckContext, bucket_locator: object, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator, *,
    expected_index: int | None, outer_upper_us: int | None, max_eval_us: int | None, require_healthy: bool, label: str,
    preloaded: tuple[StabilizationHourBucket, ArtifactLocator, BoundClock] | None = None,
) -> tuple[StabilizationHourBucket, ArtifactLocator, BoundClock, bool, bool]:
    bucket, b_loc, b_clk = preloaded or _load_bucket_clock(ctx, bucket_locator, outer_upper_us=outer_upper_us, max_eval_us=max_eval_us, label=label)
    for idx, obs in enumerate(bucket.flag_routing_evidence):
        authenticate_bound_clock(ctx, obs.clock_attestation_locator, obs.observed_at_utc, label=f"{label}.flag_routing_evidence[{idx}]")  # type: ignore[arg-type]
    authenticate_bound_clock(ctx, bucket.monitor_heartbeat.clock_attestation_locator, bucket.monitor_heartbeat.heartbeat_at_utc, label=f"{label}.monitor_heartbeat")  # type: ignore[arg-type]
    if expected_index is not None:
        require_equal(bucket.bucket_index, expected_index, field_name=f"{label}.bucket_index")
        exp_start, exp_end = compute_stabilization_bucket_window(cutover.effective_cutover_at_utc, expected_index)
        require_equal(bucket.bucket_start_at_utc, exp_start, field_name=f"{label}.bucket_start_at_utc")
        require_equal(bucket.bucket_end_at_utc, exp_end, field_name=f"{label}.bucket_end_at_utc")
    slo_ok, parity_issues = _recompute_bucket_slo_and_parity(bucket, cutover, cut_loc)
    identity_ok = not parity_issues
    if require_healthy and (not identity_ok or not slo_ok):
        raise ClosedValidationError(f"{label}: {'cutover identity mismatch in ' + repr(parity_issues) if not identity_ok else 'recomputed stabilization SLO failed'}")
    return bucket, b_loc, b_clk, slo_ok, identity_ok


def verify_stabilization_hour_bucket(
    *, store: CellObjectStorePort, bucket_locator: ArtifactLocator, cutover_effect_proof_locator: ArtifactLocator,
    cutover_execution_result_locator: ArtifactLocator | None = None, clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None, role_key_ids: Mapping[str, str] | None = None,
    rollback_role_key_ids: Mapping[str, str] | None = None, shadow_operator_key_ids: Mapping[str, str] | None = None,
    shadow_effect_key_ids: Mapping[str, str] | None = None, cert_7b_role_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None, require_healthy: bool = True,
) -> VerifiedStabilizationBucket:
    """Verify one `stabilization_hour_bucket/v1` against its cutover identity, 4 clocks and SLO."""
    if type(require_healthy) is not bool:
        raise ClosedValidationError("require_healthy: expected bool")
    ctx = make_s16_check_context(store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id, required_roles=S16_STABILIZATION_ROLE_KEYS, rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids, cert_7b_role_key_ids=cert_7b_role_key_ids)
    bounds = outer_clock_bounds(ctx, clock, previous_clock)  # type: ignore[arg-type]
    outer_up = None if bounds is None else bounds[1]
    preloaded = _load_bucket_clock(ctx, bucket_locator, outer_upper_us=outer_up, max_eval_us=None, label="stabilization_hour_bucket")
    cutover, cut_loc, proof_loc, _, _, _ = verify_s16_cutover_chain(ctx, cutover_effect_proof_locator, cutover_execution_result_locator, max_proof_verified_us=preloaded[2].timestamp_us, label="stabilization_hour_bucket")
    bucket, b_loc, b_clk, slo_ok, identity_ok = verify_bucket_in_context(ctx, bucket_locator, cutover, cut_loc, expected_index=None, outer_upper_us=outer_up, max_eval_us=None, require_healthy=require_healthy, label="stabilization_hour_bucket", preloaded=preloaded)
    return VerifiedStabilizationBucket(bucket, b_loc, cutover, cut_loc, proof_loc, slo_ok, identity_ok, b_clk.lower_us, b_clk.upper_us, ctx.role_key_ids is not None)


def _incident_ref(ctx: S16CheckContext, loc: ArtifactLocator, *, label: str) -> ArtifactLocator:
    cls_map: dict[str, Any] = {IncidentRollbackResult.SCHEMA: IncidentRollbackResult, IncidentRollbackReceipt.SCHEMA: IncidentRollbackReceipt}
    if loc.artifact_type == EffectProof.SCHEMA:
        ep = ctx.load_dict(loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=label)
        require_equal(ep["action"], INCIDENT_ROLLBACK_ACTION, field_name=f"{label}.action")
        return ctx.model(ArtifactLocator.from_dict(ep["action_result_locator"], expected_type=IncidentRollbackResult.SCHEMA), IncidentRollbackResult, label=f"{label}.result").migration_run_context_locator
    cls = cls_map.get(loc.artifact_type)
    if cls is None:
        raise ClosedValidationError(f"{label}: unsupported schema {loc.artifact_type!r}")
    return ctx.model(loc, cls, label=label).migration_run_context_locator


def _load_raw_model(store: CellObjectStorePort, locator: object, cls: type[_T]) -> _T:
    loc = ArtifactLocator.from_dict(locator, expected_type=cls.SCHEMA) if isinstance(locator, Mapping) else _typed_locator(locator, field_name=cls.__name__, expected_type=cls.SCHEMA)  # type: ignore[attr-defined]
    raw = store.get_bytes(loc.object_ref)
    doc = loads_strict_json(raw)
    if ArtifactLocator.for_canonical_bytes(cls.SCHEMA, raw) != loc or not isinstance(doc, Mapping) or canonicalize_jcs(doc) != raw:  # type: ignore[attr-defined]
        raise ClosedValidationError("digest or canonical json mismatch")
    return cls.from_dict(doc, require_signed=False)  # type: ignore[attr-defined]


def _raw_clock_interval(store: CellObjectStorePort, clk_loc: object, ts_utc: object, *, label: str) -> tuple[int, int, int]:
    clk = _load_raw_model(store, clk_loc, ClockAttestation)
    low_us, up_us = clk.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)
    ts_us = _ts_us(ts_utc, field_name=label)
    if not low_us <= ts_us <= up_us:
        raise ClosedValidationError(f"{label}: outside authenticated clock interval")
    return ts_us, low_us, up_us


def _raw_incident_outside_window(
    ctx: S16CheckContext, schema: str, doc: Mapping[str, Any], jcs_pins: tuple[bytes, bytes], window: tuple[int, int],
) -> bool:
    run_jcs, cut_jcs = jcs_pins
    start_us, end_us = window
    try:
        parsed: Any = _load_raw_model(ctx.store, doc.get("action_result_locator"), IncidentRollbackResult) if schema == EffectProof.SCHEMA and set(doc) in (set(EffectProof.CORE_KEYS), set(EffectProof.CORE_KEYS | {"integrity"})) and doc.get("action") == INCIDENT_ROLLBACK_ACTION else (IncidentRollbackResult if schema == IncidentRollbackResult.SCHEMA else IncidentRollbackReceipt).from_dict(doc, require_signed=False) if schema != EffectProof.SCHEMA else None
        if parsed is None or canonicalize_jcs(parsed.migration_run_context_locator.to_dict()) != run_jcs:
            return False
        tog_loc = parsed.toggle_event_locator if hasattr(parsed, "toggle_event_locator") else parsed.rollback_toggle_event_locator
        ivls = []
        for cls, loc, attr in ((RollbackToggleEvent, tog_loc, "toggled_at_utc"), (FeatureFlagAckRecord, parsed.feature_flag_ack_locator, "acked_at_utc"), (RollbackDrainRecord, parsed.rollback_drain_locator, "drained_at_utc")):
            ev = _load_raw_model(ctx.store, loc, cls)
            if canonicalize_jcs(ev.migration_run_context_locator.to_dict()) != run_jcs or ev.rollback_mode != INCIDENT_ROLLBACK_ACTION or (cls is not RollbackToggleEvent and ev.toggle_event_locator != tog_loc):
                return False
            ivls.append(_raw_clock_interval(ctx.store, ev.clock_attestation_locator, getattr(ev, attr), label=attr))
        eff_us, comp_us = _ts_us(parsed.effective_legacy_path_transition_at_utc, field_name="eff.ts"), _ts_us(parsed.completed_at_utc, field_name="comp.ts")
        span_low, span_up = min(*(x[1] for x in ivls), *(x[0] for x in ivls), eff_us, comp_us), max(*(x[2] for x in ivls), *(x[0] for x in ivls), eff_us, comp_us)
        return ivls[0][0] <= ivls[1][0] <= ivls[2][0] <= eff_us <= comp_us and (span_low >= end_us or (span_up < start_us and canonicalize_jcs(parsed.cutover_execution_result_locator.to_dict()) != cut_jcs))
    except (ClosedValidationError, ValueError, UnicodeDecodeError):
        return False


def _observed_outside_window(ctx: S16CheckContext, loc: ArtifactLocator, jcs_pins: tuple[bytes, bytes], window: tuple[int, int]) -> bool:
    if loc.artifact_type not in (EffectProof.SCHEMA, IncidentRollbackResult.SCHEMA, IncidentRollbackReceipt.SCHEMA):
        return False
    try:
        raw = ctx.store.get_bytes(loc.object_ref)
        doc = loads_strict_json(raw)
        if ArtifactLocator.for_canonical_bytes(loc.artifact_type, raw) != loc or not isinstance(doc, Mapping) or canonicalize_jcs(doc) != raw:
            return False
    except (ClosedValidationError, ValueError, UnicodeDecodeError):
        return False
    return _raw_incident_outside_window(ctx, loc.artifact_type, doc, jcs_pins, window)


def _raw_event_exempt(store: CellObjectStorePort, schema: str, doc: Mapping[str, Any], jcs_pins: tuple[bytes, bytes], window: tuple[int, int]) -> bool:
    run_jcs, cut_jcs = jcs_pins
    start_us, end_us = window
    try:
        ev = (RollbackToggleEvent if schema == RollbackToggleEvent.SCHEMA else FeatureFlagAckRecord).from_dict(doc, require_signed=False)
        if ev.rollback_mode != INCIDENT_ROLLBACK_ACTION or canonicalize_jcs(ev.migration_run_context_locator.to_dict()) != run_jcs:
            return False
        tog = ev if schema == RollbackToggleEvent.SCHEMA else _load_raw_model(store, ev.toggle_event_locator, RollbackToggleEvent)
        if tog.rollback_mode != INCIDENT_ROLLBACK_ACTION or canonicalize_jcs(tog.migration_run_context_locator.to_dict()) != run_jcs:
            return False
        _, el, eu = _raw_clock_interval(store, ev.clock_attestation_locator, ev.toggled_at_utc if schema == RollbackToggleEvent.SCHEMA else ev.acked_at_utc, label="ev.ts")
        _, tl, tu = (el, el, eu) if schema == RollbackToggleEvent.SCHEMA else _raw_clock_interval(store, tog.clock_attestation_locator, tog.toggled_at_utc, label="tog.ts")
        if min(el, tl) >= end_us:
            return True
        auth_b = store.get_bytes(tog.authorization_locator.object_ref)
        auth_d = loads_strict_json(auth_b)
        subj_c = ArtifactLocator.from_dict(auth_d["subject"]["cutover_execution_result_locator"], expected_type=CutoverExecutionResult.SCHEMA)
        return ArtifactLocator.for_canonical_bytes(AuthorizationReceipt.SCHEMA, auth_b) == tog.authorization_locator and auth_d.get("action") == INCIDENT_ROLLBACK_ACTION and canonicalize_jcs(auth_d["migration_run_context_locator"]) == run_jcs and max(eu, tu) < start_us and canonicalize_jcs(subj_c.to_dict()) != cut_jcs
    except (ClosedValidationError, KeyError, TypeError, ValueError, UnicodeDecodeError):
        return False


def _check_store_incident_event(ctx: S16CheckContext, ref: str, raw: bytes, schema: str, doc: Mapping[str, Any], jcs_pins: tuple[bytes, bytes], window: tuple[int, int]) -> None:
    if _raw_event_exempt(ctx.store, schema, doc, jcs_pins, window):
        return
    run_jcs, cut_jcs = jcs_pins
    start_us, end_us = window
    is_tog, ev_loc = schema == RollbackToggleEvent.SCHEMA, ArtifactLocator.for_canonical_bytes(schema, raw)
    ev = ctx.model(ev_loc, RollbackToggleEvent if is_tog else FeatureFlagAckRecord, label=f"store_event[{ref}]")
    ev_clk = authenticate_bound_clock(ctx, ev.clock_attestation_locator, ev.toggled_at_utc if is_tog else ev.acked_at_utc, label=f"store_event[{ref}]")  # type: ignore[arg-type]
    tog = ev if is_tog else ctx.model(ev.toggle_event_locator, RollbackToggleEvent, label=f"store_event[{ref}].toggle")
    low_us, up_us = (ev_clk.lower_us, ev_clk.upper_us)
    if not is_tog:
        require_equal(tog.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"store_event[{ref}].toggle.rollback_mode")
        if canonicalize_jcs(tog.migration_run_context_locator.to_dict()) != run_jcs:
            raise ClosedValidationError(f"store_event[{ref}].toggle: run mismatch")
        t_clk = authenticate_bound_clock(ctx, tog.clock_attestation_locator, tog.toggled_at_utc, label=f"store_event[{ref}].toggle")  # type: ignore[arg-type]
        low_us, up_us = min(low_us, t_clk.lower_us), max(up_us, t_clk.upper_us)
    auth = ctx.load_dict(tog.authorization_locator, AuthorizationReceipt.SCHEMA, AuthorizationReceipt.CORE_KEYS, label=f"store_event[{ref}].auth")
    require_equal(auth["action"], INCIDENT_ROLLBACK_ACTION, field_name=f"store_event[{ref}].auth.action")
    subj_cut = ArtifactLocator.from_dict(require_mapping(auth["subject"], label="auth.subject")["cutover_execution_result_locator"], expected_type=CutoverExecutionResult.SCHEMA)
    if canonicalize_jcs(auth["migration_run_context_locator"]) == run_jcs and ((up_us >= start_us and low_us < end_us) or (canonicalize_jcs(subj_cut.to_dict()) == cut_jcs and low_us < end_us)):
        raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected in store at {ref}")


def _check_store_scan_ref(
    ctx: S16CheckContext, ref: str, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator, jcs_pins: tuple[bytes, bytes, frozenset[bytes]], window: tuple[int, int],
) -> None:
    run_jcs, cut_jcs, selected_jcs = jcs_pins
    raw = ctx.store.get_bytes(ref)
    if not raw.startswith(b"{") or all(m not in raw for m in (b'"$schema":"smart_ads/incident_rollback_', b'"action":"incident_rollback"', b'"$schema":"smart_ads/stabilization_hour_bucket/v1"', b'"$schema":"smart_ads/rollback_toggle_event/v1"', b'"$schema":"smart_ads/feature_flag_ack_record/v1"')):
        return
    try:
        doc = loads_strict_json(raw)
    except (ClosedValidationError, UnicodeDecodeError, ValueError):
        return
    schema = doc.get("$schema") if isinstance(doc, Mapping) else None
    if schema == StabilizationHourBucket.SCHEMA:
        doc_cut = doc.get("cutover_execution_result_locator")
        if isinstance(doc_cut, Mapping) and canonicalize_jcs(doc_cut) == cut_jcs and canonicalize_jcs(ArtifactLocator.for_canonical_bytes(StabilizationHourBucket.SCHEMA, raw).to_dict()) not in selected_jcs:
            cand_b = ctx.model(ArtifactLocator.for_canonical_bytes(StabilizationHourBucket.SCHEMA, raw), StabilizationHourBucket, label=f"store_bucket[{ref}]")
            ctx.require_signer(cand_b, "monitoring_verifier", label=f"store_bucket[{ref}]")
            slo_ok, parity_issues = _recompute_bucket_slo_and_parity(cand_b, cutover, cut_loc)
            if not slo_ok or parity_issues:
                raise ClosedValidationError(f"stabilization_period_completion_record: disqualifying bucket detected in store at {ref}")
    elif schema in (RollbackToggleEvent.SCHEMA, FeatureFlagAckRecord.SCHEMA) and doc.get("rollback_mode") == INCIDENT_ROLLBACK_ACTION:
        doc_run = doc.get("migration_run_context_locator")
        if isinstance(doc_run, Mapping) and canonicalize_jcs(doc_run) == run_jcs:
            _check_store_incident_event(ctx, ref, raw, str(schema), doc, (run_jcs, cut_jcs), window)
    elif schema in (IncidentRollbackResult.SCHEMA, IncidentRollbackReceipt.SCHEMA) or (schema == EffectProof.SCHEMA and doc.get("action") == INCIDENT_ROLLBACK_ACTION):
        doc_run = doc.get("migration_run_context_locator")
        if isinstance(doc_run, Mapping) and canonicalize_jcs(doc_run) == run_jcs and not _raw_incident_outside_window(ctx, str(schema), doc, (run_jcs, cut_jcs), window):
            if canonicalize_jcs(_incident_ref(ctx, ArtifactLocator.for_canonical_bytes(str(schema), raw), label=f"store_incident[{ref}]").to_dict()) == run_jcs:
                raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected in store at {ref}")


def _check_no_incident_rollback(ctx: S16CheckContext, observed: object, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator, selected_jcs: frozenset[bytes], window: tuple[int, int]) -> None:
    if isinstance(observed, (str, bytes, Mapping)) or not isinstance(observed, Sequence):
        raise ClosedValidationError("observed_incident_rollback_locators: expected sequence of ArtifactLocator")
    iter_fn = getattr(ctx.store, "iter_object_refs", None)
    if not callable(iter_fn):
        raise ClosedValidationError("stabilization_period_completion_record: store must support iter_object_refs() for complete incident scan")
    run_jcs, cut_jcs = canonicalize_jcs(cutover.migration_run_context_locator.to_dict()), canonicalize_jcs(cut_loc.to_dict())
    jcs_pins = (run_jcs, cut_jcs, selected_jcs)
    for idx, item in enumerate(observed):
        loc = _typed_locator(item, field_name=f"observed_incident_rollback_locators[{idx}]")
        if not _observed_outside_window(ctx, loc, (run_jcs, cut_jcs), window):
            if canonicalize_jcs(_incident_ref(ctx, loc, label=f"observed_incident[{idx}]").to_dict()) == run_jcs:
                raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected at observed[{idx}]")
    for ref in iter_fn():
        _check_store_scan_ref(ctx, ref, cutover, cut_loc, jcs_pins, window)


def verify_stabilization_period_completion(
    *, store: CellObjectStorePort, completion_locator: ArtifactLocator, observed_incident_rollback_locators: Sequence[ArtifactLocator],
    cutover_effect_proof_locator: ArtifactLocator | None = None, clock: ClockAttestation | None = None, previous_clock: ClockAttestation | None = None,
    role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None, shadow_operator_key_ids: Mapping[str, str] | None = None,
    shadow_effect_key_ids: Mapping[str, str] | None = None, cert_7b_role_key_ids: Mapping[str, str] | None = None, signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True, allow_unpinned: bool = False, expected_clock_key_id: str | None = None,
) -> VerifiedStabilizationCompletion:
    """Verify `stabilization_period_completion_record/v1` across all 336 contiguous buckets and explicit rollback check."""
    ctx = make_s16_check_context(store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id, required_roles=S16_STABILIZATION_ROLE_KEYS, rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids, cert_7b_role_key_ids=cert_7b_role_key_ids)
    bounds, rec_loc = outer_clock_bounds(ctx, clock, previous_clock), _typed_locator(completion_locator, field_name="completion_locator", expected_type=StabilizationPeriodCompletionRecord.SCHEMA)  # type: ignore[arg-type]
    record = ctx.model(rec_loc, StabilizationPeriodCompletionRecord, label="stabilization_period_completion_record")
    same_locator(record.locator(), rec_loc, field_name="stabilization_period_completion_record.locator")
    ctx.require_signer(record, "stabilization_verifier", label="stabilization_period_completion_record")
    if cutover_effect_proof_locator is not None:
        same_locator(record.cutover_effect_proof_locator, _typed_locator(cutover_effect_proof_locator, field_name="cutover_effect_proof_locator", expected_type=EffectProof.SCHEMA), field_name="cutover_effect_proof_locator")
    rec_clk = authenticate_bound_clock(ctx, record.clock_attestation_locator, record.completed_at_utc, label="stabilization_period_completion_record")  # type: ignore[arg-type]
    if bounds is not None and rec_clk.timestamp_us > bounds[1]:
        raise ClosedValidationError("stabilization_period_completion_record.completed_at_utc: later than caller clock upper bound")
    cutover, cut_loc, proof_loc, _, _, _ = verify_s16_cutover_chain(ctx, record.cutover_effect_proof_locator, record.cutover_execution_result_locator, max_proof_verified_us=rec_clk.timestamp_us, label="stabilization_period_completion_record")
    for name in _BUCKET_IDENTITY_FIELDS:
        _same_val(getattr(record, name), getattr(cutover, name), field_name=f"stabilization_period_completion_record.{name}")
    require_equal(record.coverage_start_at_utc, cutover.effective_cutover_at_utc, field_name="stabilization_period_completion_record.coverage_start_at_utc")
    require_equal(record.coverage_end_at_utc, compute_stabilization_coverage_end_utc(cutover.effective_cutover_at_utc), field_name="stabilization_period_completion_record.coverage_end_at_utc")
    outer_up = None if bounds is None else bounds[1]
    for idx, b_loc in enumerate(record.bucket_locators):
        verify_bucket_in_context(ctx, b_loc, cutover, cut_loc, expected_index=idx, outer_upper_us=outer_up, max_eval_us=rec_clk.timestamp_us, require_healthy=True, label=f"stabilization_period_completion_record.bucket[{idx}]")
    window = (_ts_us(record.coverage_start_at_utc, field_name="coverage_start_at_utc"), _ts_us(record.coverage_end_at_utc, field_name="coverage_end_at_utc"))
    selected_jcs = frozenset(canonicalize_jcs(b_loc.to_dict()) for b_loc in record.bucket_locators)
    _check_no_incident_rollback(ctx, observed_incident_rollback_locators, cutover, cut_loc, selected_jcs, window)
    return VerifiedStabilizationCompletion(record, rec_loc, cutover, cut_loc, proof_loc, STABILIZATION_BUCKET_COUNT, rec_clk.lower_us, rec_clk.upper_us, ctx.role_key_ids is not None)


__all__ = [
    "S16CheckContext", "S16_STABILIZATION_ROLE_KEYS", "VerifiedStabilizationBucket", "VerifiedStabilizationCompletion",
    "make_s16_check_context", "verify_bucket_in_context", "verify_s16_cutover_chain", "verify_stabilization_hour_bucket", "verify_stabilization_period_completion"]
