"""Store-backed post-cutover 336-hour stabilization verifiers (S16 Wave 2A; ADR-0001 §§11.3, 12.3, 12.7)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, TypeVar

from smart_ads.application.consumer_verification import authenticate_s16_bound_clock
from smart_ads.application.gate3_verification import verify_clock_monotonicity
from smart_ads.application.gate4_cutover_verification import ExpectedGate4VerifierIdentity
from smart_ads.application.non_pr4_effect_verification import verify_completion_retention_cas_proofs, verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _check_store_and_verifier, _load_verified_p1_dict, _load_verified_p1_model, _ts_us
from smart_ads.application.readiness_attestation_verification import chain_record, outer_clock_bounds, verify_gate4_readiness_predecessors, verify_s16_cutover_readback
from smart_ads.application.readiness_manifest_slots import check_s15_role_map, require_exact_predecessors, verify_live_certification_head_chain
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity
from smart_ads.application.retention_service import _verify_incident_checkpoint_retained_proofs, verify_retention_root
from smart_ads.application.rollback_drill_checks import BoundClock, authenticate_bound_clock, require_equal, same_locator
from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, _typed_locator, sort_artifact_locators
from smart_ads.contracts.gate4_cutover import CutoverExecutionResult, CutoverTarget, Gate4FreshnessProfile, Gate4VerificationRecord, compute_gate4_valid_until_utc, validate_cutover_target_subject
from smart_ads.contracts.incident_rollback import INCIDENT_ROLLBACK_ACTION, INCIDENT_ROLLBACK_DAG_SLOT, IncidentRollbackReceipt, IncidentRollbackResult, IncidentRollbackTarget, validate_incident_rollback_target_subject
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256, loads_strict_json, p1_content_digest
from smart_ads.contracts.readiness_manifest import MigrationManifest
from smart_ads.contracts.retention import RetentionRoot, RetentionRootSetHead
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, require_mapping, validate_ed25519_key_id, validate_sha256_prefixed
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA
from smart_ads.contracts.stabilization import STABILIZATION_BUCKET_COUNT, StabilizationHourBucket, StabilizationPeriodCompletionRecord, compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc, is_error_rate_below_slo
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.consumer import ConsumerRoutingAnalyzerPort, P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, EnumerableCellObjectStorePort, ParquetLandingCodecPort

_T = TypeVar("_T")
S16_STABILIZATION_ROLE_KEYS: Final[tuple[str, ...]] = (
    "cutover_authorizer", "reservation_service", "cutover_executor", "consumption_ledger", "readiness_builder", "readiness_validator",
    "readiness_authorizer", "readiness_attestation_executor", "readiness_attestor", "deployment_verifier", "workload_identity_verifier",
    "delivery_decision_owner", "registry_publisher", "gate4_policy_owner", "gate4_verifier", "certification_head_service",
    "certification_transition_authority", "protected_release_verifier", "monitoring_verifier", "stabilization_verifier",
    "hermes_deployment_surface_verifier", "consumer_routing_verifier")
S16_INCIDENT_EXEMPTION_ROLE_KEYS: Final[tuple[str, ...]] = (
    "incident_rollback_authorizer", "rollback_executor", "toggle_executor", "hermes_runtime", "routing_runtime", "rollback_verifier")
S16_COMPLETION_RETENTION_ROLE_KEYS: Final[tuple[str, ...]] = ("retention_root_set_service", "retention_authority", "retention_executor")
_INC_EXEMPT_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (
    ("authorization", "incident_rollback_authorizer"), ("reservation", "reservation_service"), ("execution", "rollback_executor"),
    ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"))
_CERT_CORE_KEYS: Final[frozenset[str]] = frozenset("$schema migration_run_context_locator transition_locator certified_fingerprint_digest issued_at_utc valid_until_utc".split())
_CUTOVER_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (("authorization", "cutover_authorizer"), ("reservation", "reservation_service"), ("execution", "cutover_executor"), ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"))
_CUTOVER_PREDECESSOR_TYPES: Final[tuple[str, ...]] = ("smart_ads/migration_manifest/v1", "smart_ads/manifest_validation_record/v1", "smart_ads/readiness_attestation/v1", EffectProof.SCHEMA, Gate4VerificationRecord.SCHEMA, "smart_ads/legacy_seam_release/v1")
_G4_TARGET_PARITY: Final[tuple[str, ...]] = ("migration_run_context_locator", "manifest_locator", "manifest_digest", "manifest_validation_record_locator", "readiness_attestation_locator", "readiness_attestation_effect_proof_locator", "legacy_seam_release_locator", "live_certification_head_locator", "live_certification_head_epoch", "live_certification_head_digest", "certified_fingerprint_digest", "live_certification_certificate_locator")
_BUCKET_IDENTITY_FIELDS: Final[tuple[str, ...]] = ("migration_run_context_locator", "tripartite_cutover_digest", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "flag_key", "routing_target", "effective_cutover_at_utc")
@dataclass(frozen=True, slots=True)
class VerifiedStabilizationBucket:
    """`stabilization_hour_bucket/v1` verified against its cutover identity, 4 clocks and SLO."""
    bucket: StabilizationHourBucket; bucket_locator: ArtifactLocator; cutover_result: CutoverExecutionResult
    cutover_result_locator: ArtifactLocator; cutover_effect_proof_locator: ArtifactLocator; slo_ok: bool
    identity_ok: bool; clock_lower_us: int; clock_upper_us: int; role_keys_pinned: bool
@dataclass(frozen=True, slots=True)
class VerifiedStabilizationCompletion:
    """`stabilization_period_completion_record/v1` verified across all 336 contiguous relative buckets."""
    record: StabilizationPeriodCompletionRecord; record_locator: ArtifactLocator; cutover_result: CutoverExecutionResult
    cutover_result_locator: ArtifactLocator; cutover_effect_proof_locator: ArtifactLocator; bucket_count_verified: int
    clock_lower_us: int; clock_upper_us: int; role_keys_pinned: bool
@dataclass(frozen=True, slots=True)
class S16CheckContext:
    """Validated store, signature verifier, role pins and clock pin shared across S16 checks."""
    store: CellObjectStorePort; verifier: P1SignatureVerifierPort | None; require_signed: bool; allow_unpinned: bool
    role_key_ids: Mapping[str, str] | None; clock_key_id: str | None; parquet_codec: ParquetLandingCodecPort | None = None
    rollback_role_key_ids: Mapping[str, str] | None = None; shadow_operator_key_ids: Mapping[str, str] | None = None
    shadow_effect_key_ids: Mapping[str, str] | None = None; cert_7b_role_key_ids: Mapping[str, str] | None = None
    cert_7b_algorithm_digests: Mapping[str, str] | None = None; incident_role_key_ids: Mapping[str, str] | None = None
    retention_role_key_ids: Mapping[str, str] | None = None
    expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity | None = None
    expected_validator_identity: ExpectedValidatorIdentity | None = None
    routing_analyzer: ConsumerRoutingAnalyzerPort | None = None

    def model(self, locator: object, cls: type[_T], *, label: str) -> _T:
        return _load_verified_p1_model(self.store, _typed_locator(locator, field_name=label, expected_type=cls.SCHEMA), cls, signature_verifier=self.verifier, require_signed=self.require_signed, label=label)  # type: ignore[attr-defined]

    def load_dict(self, locator: object, schema: str, core_keys: frozenset[str] | None, *, label: str) -> dict[str, Any]:
        return _load_verified_p1_dict(self.store, _typed_locator(locator, field_name=label, expected_type=schema), expected_schema=schema, core_keys=core_keys, signature_verifier=self.verifier, require_signed=self.require_signed, label=label)

    def _pinned(self, integ: P1Integrity | None, role: str, *, label: str, pins: str = "role_key_ids") -> None:
        keys = getattr(self, pins)
        if keys is None and pins == "incident_role_key_ids" and self.role_key_ids is not None and role in self.role_key_ids:
            keys = self.role_key_ids
        if keys is not None and (integ is None or integ.key_id != keys[role]):
            hist = getattr(self.verifier, "is_authenticated_historical_role_key", None)
            if not (callable(hist) and hist(integ, role)): raise ClosedValidationError(f"{label}.integrity.key_id: does not match {pins}[{role!r}]")

    def require_signer(self, record: Any, role: str, *, label: str, pins: str = "role_key_ids") -> None:
        self._pinned(getattr(record, "integrity", None), role, label=label, pins=pins)

    def require_dict_signer(self, doc: Mapping[str, Any], role: str, *, label: str, pins: str = "role_key_ids") -> None:
        raw = doc.get("integrity")
        self._pinned(None if raw is None else P1Integrity.from_dict(raw, require_signed=self.require_signed), role, label=label, pins=pins)

    def effect_keys(self, mapping: tuple[tuple[str, str], ...]) -> Mapping[str, str] | None:
        if self.role_key_ids is None: return None
        merged = {**self.role_key_ids, **(self.incident_role_key_ids or {})}
        if any(role not in merged for _, role in mapping):
            if self.allow_unpinned: return None
            raise ClosedValidationError("incident_role_key_ids: missing required effect role pin")
        return MappingProxyType({slot: merged[role] for slot, role in mapping})

    def all_pinned(self, *, inc: bool = False, ret: bool = False) -> bool:
        return None not in (self.role_key_ids, self.rollback_role_key_ids, self.shadow_operator_key_ids, self.shadow_effect_key_ids, self.cert_7b_role_key_ids, self.cert_7b_algorithm_digests, self.clock_key_id, self.expected_gate4_verifier_identity, self.expected_validator_identity) and (not inc or self.incident_role_key_ids is not None) and (not ret or self.retention_role_key_ids is not None)


def _check_pin_group(val: object, req_keys: tuple[str, ...], *, name: str, required: bool, taken: set[str]) -> Mapping[str, str] | None:
    if val is None:
        if required: raise ClosedValidationError(f"{name}: required when require_signed=True and allow_unpinned=False")
        return None
    if not isinstance(val, Mapping) or set(val) != set(req_keys): raise ClosedValidationError(f"{name}: must pin exactly {list(req_keys)!r}")
    checked = {r: validate_ed25519_key_id(val[r], field_name=f"{name}[{r!r}]") for r in req_keys}
    if len(set(vals := list(checked.values()))) != len(vals) or (taken & set(vals)): raise ClosedValidationError(f"{name}: keys must be pairwise distinct from role_key_ids and expected_clock_key_id")
    taken.update(vals)
    return MappingProxyType(checked)


def _check_extra_pins(checked_req: bool, allow_unpinned: bool, roles: Mapping[str, str] | None, clock_key: str | None, alg: object, inc: object, req_inc: bool, ret: object, req_ret: bool, g4_id: object, val_id: object) -> tuple[Any, ...]:
    req_pin = checked_req and not allow_unpinned
    if alg is None:
        if req_pin: raise ClosedValidationError("cert_7b_algorithm_digests: required when require_signed=True and allow_unpinned=False")
        alg_map = None
    else:
        if not isinstance(alg, Mapping) or set(alg) != {"candidate", "reference"}: raise ClosedValidationError("cert_7b_algorithm_digests: expected exactly {'candidate', 'reference'}")
        alg_map = MappingProxyType({k: validate_sha256_prefixed(alg[k], field_name=f"cert_7b_algorithm_digests[{k!r}]") for k in ("candidate", "reference")})
    taken = ({clock_key} if clock_key is not None else set()) | (set(roles.values()) if roles is not None else set())
    inc_map = _check_pin_group(inc, S16_INCIDENT_EXEMPTION_ROLE_KEYS, name="incident_role_key_ids", required=req_inc and req_pin, taken=taken)
    ret_map = _check_pin_group(ret, S16_COMPLETION_RETENTION_ROLE_KEYS, name="retention_role_key_ids", required=req_ret and req_pin, taken=taken)
    if g4_id is None and req_pin: raise ClosedValidationError("expected_gate4_verifier_identity: required when require_signed=True and allow_unpinned=False")
    if g4_id is not None and type(g4_id) is not ExpectedGate4VerifierIdentity: raise ClosedValidationError("expected_gate4_verifier_identity: expected ExpectedGate4VerifierIdentity")
    if val_id is None and req_pin: raise ClosedValidationError("expected_validator_identity: required when require_signed=True and allow_unpinned=False")
    if val_id is not None and type(val_id) is not ExpectedValidatorIdentity: raise ClosedValidationError("expected_validator_identity: expected ExpectedValidatorIdentity")
    return alg_map, inc_map, ret_map, g4_id, val_id


def make_s16_check_context(*, store: object, signature_verifier: object, require_signed: object, role_key_ids: object, allow_unpinned: object, expected_clock_key_id: object, required_roles: Iterable[str], rollback_role_key_ids: object = None, shadow_operator_key_ids: object = None, shadow_effect_key_ids: object = None, cert_7b_role_key_ids: object = None, cert_7b_algorithm_digests: object = None, incident_role_key_ids: object = None, require_incident_roles: bool = False, retention_role_key_ids: object = None, require_retention_roles: bool = False, expected_gate4_verifier_identity: object = None, expected_validator_identity: object = None, routing_analyzer: object = None) -> S16CheckContext:
    checked_store, checked_ver, checked_req = _check_store_and_verifier(store, signature_verifier, require_signed)
    if type(allow_unpinned) is not bool: raise ClosedValidationError("allow_unpinned: expected bool")
    if routing_analyzer is not None and (not isinstance(routing_analyzer, ConsumerRoutingAnalyzerPort) or not callable(getattr(routing_analyzer, "analyze_consumer_routing", None))): raise ClosedValidationError("routing_analyzer: expected ConsumerRoutingAnalyzerPort")
    if role_key_ids is None and checked_req and not allow_unpinned: raise ClosedValidationError("role_key_ids: required when require_signed=True and allow_unpinned=False")
    maps = check_s15_role_map(role_key_ids, required_roles=required_roles, rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids, require_signed=checked_req, allow_unpinned=allow_unpinned, cert_7b_role_key_ids=cert_7b_role_key_ids)
    clock_key = None
    if expected_clock_key_id is None and checked_req and not allow_unpinned: raise ClosedValidationError("expected_clock_key_id: required when require_signed=True and allow_unpinned=False")
    if expected_clock_key_id is not None:
        clock_key = validate_ed25519_key_id(expected_clock_key_id, field_name="expected_clock_key_id")
        if maps.roles is not None and clock_key in set(maps.roles.values()): raise ClosedValidationError("expected_clock_key_id: must be distinct from role_key_ids")
    alg_map, inc_map, ret_map, g4_id, val_id = _check_extra_pins(checked_req, allow_unpinned, maps.roles, clock_key, cert_7b_algorithm_digests, incident_role_key_ids, require_incident_roles, retention_role_key_ids, require_retention_roles, expected_gate4_verifier_identity, expected_validator_identity)
    return S16CheckContext(checked_store, checked_ver, checked_req, allow_unpinned, maps.roles, clock_key, None, maps.rollback, maps.shadow_operator, maps.shadow_effect, maps.cert_7b, alg_map, inc_map, ret_map, g4_id, val_id, routing_analyzer)

def _same_val(observed: object, expected: object, *, field_name: str) -> None:
    same_locator(_typed_locator(observed, field_name=field_name), expected, field_name=field_name) if isinstance(expected, ArtifactLocator) else require_equal(observed, expected, field_name=field_name)

def _verify_g4_manifest(ctx: S16CheckContext, g4: Gate4VerificationRecord, target: CutoverTarget, g4_clk: BoundClock, cert_until_us: int, *, label: str) -> tuple[MigrationManifest, int]:
    m_lbl = f"{label}.manifest"
    manifest = ctx.model(g4.manifest_locator, MigrationManifest, label=m_lbl)
    same_locator(manifest.locator(), g4.manifest_locator, field_name=f"{m_lbl}.locator")
    ctx.require_signer(manifest, "readiness_builder", label=m_lbl)
    require_equal(p1_content_digest(manifest.to_dict()), g4.manifest_digest, field_name=f"{label}.manifest_digest")
    con, leg = manifest.tripartite_target.consumer_side, manifest.tripartite_target.legacy_side
    for attr, obs, exp in (("migration_run_context_locator", manifest.migration_run_context_locator, g4.migration_run_context_locator), ("live_certification_head_locator", manifest.live_certification_head_locator, g4.live_certification_head_locator), ("live_certification_certificate_locator", manifest.slot_locator("live_certification_certificate"), g4.live_certification_certificate_locator), ("tripartite_equality_digest", manifest.tripartite_target.tripartite_digest, g4.tripartite_equality_digest), ("legacy_seam_release_locator", leg.legacy_seam_release_locator, g4.legacy_seam_release_locator), ("consumer_repository", con.repository, target.consumer_repository), ("consumer_commit_sha", con.commit_sha, target.consumer_commit_sha), ("consumer_feature_flag_contract_locator", con.feature_flag_contract_locator, target.consumer_feature_flag_contract_locator), ("ibvi_ads_delegation_contract_locator", con.ibvi_ads_delegation_contract_locator, target.ibvi_ads_delegation_contract_locator)):
        _same_val(obs, exp, field_name=f"{m_lbl}.{attr}")
    gen_us = _ts_us(manifest.generated_at_utc, field_name=f"{m_lbl}.generated_at_utc")
    if gen_us > g4_clk.timestamp_us or gen_us >= cert_until_us: raise ClosedValidationError(f"{m_lbl}.generated_at_utc: after Gate-4 clock or not before certificate valid_until_utc")
    return manifest, gen_us

def _verify_g4_profile_and_cert(ctx: S16CheckContext, g4: Gate4VerificationRecord, g4_clk: BoundClock, target: CutoverTarget, *, label: str) -> tuple[tuple[int, int, int, int, int, int], int, MigrationManifest]:
    prof = ctx.model(g4.gate4_freshness_profile_locator, Gate4FreshnessProfile, label=f"{label}.profile")
    same_locator(prof.locator(), g4.gate4_freshness_profile_locator, field_name=f"{label}.profile.locator")
    ctx.require_signer(prof, "gate4_policy_owner", label=f"{label}.profile")
    p_issued, p_until = _ts_us(prof.issued_at_utc, field_name=f"{label}.profile.issued_at_utc"), _ts_us(prof.valid_until_utc, field_name=f"{label}.profile.valid_until_utc")
    if g4_clk.lower_us < p_issued or g4_clk.upper_us > p_until or g4_clk.uncertainty_ms > prof.maximum_clock_uncertainty_ms: raise ClosedValidationError(f"{label}.gate4: clock outside profile window or uncertainty limit")
    manifest, man_gen_us = _verify_g4_manifest(ctx, g4, target, g4_clk, _ts_us(target.live_certification_certificate_valid_until_utc, field_name=f"{label}.target.cert_valid_until_utc"), label=label)
    hb = verify_live_certification_head_chain(ctx, g4.live_certification_head_locator, expected_run=g4.migration_run_context_locator, expected_transition_loc=manifest.slot_locator("live_certification_transition"), expected_certificate_loc=g4.live_certification_certificate_locator, expected_selection_loc=manifest.slot_locator("gate3_selection"), expected_7b_loc=manifest.slot_locator("certification_7b"), expected_fingerprint=g4.certified_fingerprint_digest, resolved_state=None, expected_effect_proof_locs=(manifest.slot_locator("candidate_live_call_7b_effect_proof"), manifest.slot_locator("reference_live_call_7b_effect_proof")))  # type: ignore[arg-type]
    require_equal(hb.head_epoch, g4.live_certification_head_epoch, field_name=f"{label}.head.head_epoch")
    cert_doc = ctx.load_dict(g4.live_certification_certificate_locator, LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, _CERT_CORE_KEYS, label=f"{label}.cert")
    if g4_clk.lower_us < hb.certificate_issued_us or g4_clk.upper_us >= hb.certificate_valid_until_us or g4_clk.lower_us < hb.latest_us or hb.latest_us > man_gen_us: raise ClosedValidationError(f"{label}.cert: window or head publication chronology violated")
    require_equal(_ts_us(target.live_certification_certificate_valid_until_utc, field_name=f"{label}.target.cert_valid_until_utc"), hb.certificate_valid_until_us, field_name=f"{label}.cert_valid_until_utc")
    require_equal(g4.valid_until_utc, compute_gate4_valid_until_utc(g4.verified_at_utc, str(cert_doc["valid_until_utc"])), field_name=f"{label}.gate4.valid_until_utc")
    return (max(hb.certificate_issued_us, hb.latest_us), hb.certificate_valid_until_us, p_issued, p_until, prof.maximum_clock_uncertainty_ms, prof.maximum_cutover_dispatch_deadline_seconds), man_gen_us, manifest

def _verify_cutover_gate4(ctx: S16CheckContext, target: CutoverTarget, proof: Mapping[str, Any], auth: Mapping[str, Any], *, label: str) -> tuple[BoundClock, int, tuple[int, int, int, int, int, int], MigrationManifest]:
    expected_preds = (target.manifest_locator, target.manifest_validation_record_locator, target.readiness_attestation_locator, target.readiness_attestation_effect_proof_locator, target.gate4_verification_record_locator, target.legacy_seam_release_locator)
    if require_exact_predecessors(auth, expected_preds, label=f"{label}.cutover_authorization") != {canonicalize_jcs(loc.to_dict()) for loc in expected_preds}: raise ClosedValidationError(f"{label}.cutover_authorization.predecessor_locators: unexpected predecessor")
    g4 = ctx.model(target.gate4_verification_record_locator, Gate4VerificationRecord, label=f"{label}.gate4")
    same_locator(g4.locator(), target.gate4_verification_record_locator, field_name=f"{label}.gate4.locator")
    ctx.require_signer(g4, "gate4_verifier", label=f"{label}.gate4")
    if ctx.expected_gate4_verifier_identity is not None:
        require_equal(g4.verifier_build_digest, ctx.expected_gate4_verifier_identity.verifier_build_digest, field_name=f"{label}.gate4.verifier_build_digest")
        require_equal(g4.verifier_profile_digest, ctx.expected_gate4_verifier_identity.verifier_profile_digest, field_name=f"{label}.gate4.verifier_profile_digest")
    g4_clk = authenticate_s16_bound_clock(ctx, g4.clock_attestation_locator, g4.verified_at_utc, label=f"{label}.gate4")  # type: ignore[arg-type]
    for name in _G4_TARGET_PARITY: _same_val(getattr(target, name), getattr(g4, name), field_name=f"{label}.gate4.{name}")
    require_equal(target.tripartite_cutover_digest, g4.tripartite_equality_digest, field_name=f"{label}.tripartite_cutover_digest")
    require_equal(target.gate4_valid_until_utc, g4.valid_until_utc, field_name=f"{label}.gate4_valid_until_utc")
    pc, man_gen_us, manifest = _verify_g4_profile_and_cert(ctx, g4, g4_clk, target, label=label)
    verify_gate4_readiness_predecessors(ctx, g4, manifest, target, proof, auth, g4_clk.timestamp_us, man_gen_us, pc[1], label=f"{label}.readiness")
    return g4_clk, _ts_us(g4.valid_until_utc, field_name=f"{label}.gate4.valid_until_utc"), pc, manifest

def _verify_cutover_boundaries(ctx: S16CheckContext, cutover: CutoverExecutionResult, target: CutoverTarget, proof: Mapping[str, Any], auth: Mapping[str, Any], g4_bounds: tuple[BoundClock, int, tuple[int, int, int, int, int, int]], *, label: str) -> BoundClock:
    g4_clk, g4_until_us, (cert_issued_us, cert_until_us, prof_issued_us, prof_until_us, max_unc_ms, max_dispatch_s) = g4_bounds
    resv = chain_record(ctx, proof, "reservation_locator", AuthorizationReservationRecord, label="cutover_effect_proof")  # type: ignore[arg-type]
    exec_r = chain_record(ctx, proof, "execution_locator", ExecutionReceipt, label="cutover_effect_proof")  # type: ignore[arg-type]
    issued, reserved = _ts_us(auth["issued_at_utc"], field_name="cutover.authorization.issued_at_utc"), _ts_us(resv["reserved_at_utc"], field_name="cutover.reservation.reserved_at_utc")
    if not g4_clk.timestamp_us <= issued <= reserved: raise ClosedValidationError(f"{label}: gate4.verified_at_utc <= cutover authorization.issued_at_utc <= reserved violated")
    if g4_clk.upper_us >= cert_until_us: raise ClosedValidationError(f"{label}: gate4 clock upper bound not before certificate valid_until_utc")
    res_clk = authenticate_s16_bound_clock(ctx, cutover.reservation_clock_attestation_locator, resv["reserved_at_utc"], label=f"{label}.res_boundary")  # type: ignore[arg-type]
    if canonicalize_jcs(cutover.reservation_clock_attestation_locator.to_dict()) == canonicalize_jcs(cutover.pre_io_clock_attestation_locator.to_dict()): raise ClosedValidationError(f"{label}: pre_io_clock must differ from reservation_clock")
    pre_clk = authenticate_s16_bound_clock(ctx, cutover.pre_io_clock_attestation_locator, cutover.effective_cutover_at_utc, label=f"{label}.pre_io_boundary")  # type: ignore[arg-type]
    if reserved > pre_clk.timestamp_us: raise ClosedValidationError(f"{label}: reservation.reserved_at_utc later than effective_cutover_at_utc")
    verify_clock_monotonicity(res_clk.clock, pre_clk.clock)
    if pre_clk.upper_us - res_clk.lower_us > max_dispatch_s * 1_000_000: raise ClosedValidationError(f"{label}: cutover dispatch deadline exceeded between reservation and pre_io clocks")
    for b_lbl, clk in (("reservation", res_clk), ("pre_io", pre_clk)):
        if clk.uncertainty_ms > max_unc_ms: raise ClosedValidationError(f"{label}.{b_lbl}: clock uncertainty exceeds gate4_freshness_profile maximum")
        if clk.lower_us < cert_issued_us or clk.lower_us < prof_issued_us: raise ClosedValidationError(f"{label}.{b_lbl}: clock lower bound precedes certificate or profile issued_at_utc")
        if clk.upper_us > prof_until_us or clk.upper_us > g4_until_us or clk.upper_us >= cert_until_us: raise ClosedValidationError(f"{label}.{b_lbl}: clock upper bound exceeds profile, gate4, or certificate valid_until_utc")
    for obs_h, obs_c in ((cutover.reservation_observed_head_locator, cutover.reservation_observed_certificate_locator), (cutover.pre_io_observed_head_locator, cutover.pre_io_observed_certificate_locator)):
        same_locator(obs_h, cutover.live_certification_head_locator, field_name=f"{label}.observed_head")
        same_locator(obs_c, target.live_certification_certificate_locator, field_name=f"{label}.observed_cert")
    if pre_clk.timestamp_us > _ts_us(exec_r["executed_at_utc"], field_name="cutover.execution.executed_at_utc"): raise ClosedValidationError(f"{label}: effective_cutover_at_utc later than cutover execution.executed_at_utc")
    return pre_clk

def verify_s16_cutover_chain(ctx: S16CheckContext, cutover_proof_locator: object, cutover_result_locator: object | None, *, max_proof_verified_us: int | None = None, label: str) -> tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator, dict[str, Any], dict[str, Any], BoundClock]:
    proof_loc = _typed_locator(cutover_proof_locator, field_name=f"{label}.cutover_effect_proof_locator", expected_type=EffectProof.SCHEMA)
    if cutover_result_locator is not None: res_loc = _typed_locator(cutover_result_locator, field_name=f"{label}.cutover_execution_result_locator", expected_type=CutoverExecutionResult.SCHEMA)
    else:
        ep = ctx.load_dict(proof_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label="cutover_effect_proof")
        res_loc = _typed_locator(ArtifactLocator.from_dict(ep["action_result_locator"], expected_type=CutoverExecutionResult.SCHEMA), field_name="cutover_effect_proof.action_result_locator", expected_type=CutoverExecutionResult.SCHEMA)
    cutover = ctx.model(res_loc, CutoverExecutionResult, label="cutover_execution_result")
    same_locator(cutover.locator(), res_loc, field_name="cutover_execution_result.locator")
    ctx.require_signer(cutover, "cutover_executor", label="cutover_execution_result")
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(store=ctx.store, effect_proof_locator=proof_loc, expected_action="cutover_execution", expected_dag_slot="cutover_effect_proof", expected_result_schema=CutoverExecutionResult.SCHEMA, expected_result_locator=res_loc, subject_validator=lambda subj: validate_cutover_target_subject(subj, cutover), signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(_CUTOVER_EFFECT_ROLES), required_predecessor_types=_CUTOVER_PREDECESSOR_TYPES, allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=max_proof_verified_us)
    target = validate_cutover_target_subject(require_mapping(auth["subject"], label="cutover_effect_proof.authorization.subject"), cutover)
    g4_clk, g4_until_us, pc, manifest = _verify_cutover_gate4(ctx, target, proof, auth, label=label)
    pre_clk = _verify_cutover_boundaries(ctx, cutover, target, proof, auth, (g4_clk, g4_until_us, pc), label=label)
    verify_s16_cutover_readback(ctx, cutover, manifest, pre_clk, label=label)
    return cutover, res_loc, proof_loc, proof, auth, pre_clk
def _bucket_parity_issues(bucket: StabilizationHourBucket, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator) -> list[str]:
    issues = [nm for nm, o, e in (("cutover_execution_result_locator", bucket.cutover_execution_result_locator, cut_loc), ("cutover_execution_result_digest", bucket.cutover_execution_result_digest, cut_loc.content_digest), *((n, getattr(bucket, n), getattr(cutover, n)) for n in _BUCKET_IDENTITY_FIELDS)) if (canonicalize_jcs(o.to_dict()) != canonicalize_jcs(e.to_dict()) if isinstance(e, ArtifactLocator) else o != e)]
    return issues + [f"flag_routing_evidence[{i}]" for i, o in enumerate(bucket.flag_routing_evidence) if o.observed_flag_key != cutover.flag_key or o.observed_routing_target != cutover.routing_target]
def _recompute_bucket_slo_and_parity(bucket: StabilizationHourBucket, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator) -> tuple[bool, list[str]]:
    issues = _bucket_parity_issues(bucket, cutover, cut_loc)
    slo_ok = bucket.slo_met is True and is_error_rate_below_slo(bucket.error_count, bucket.gateway_query_count) and bucket.monitor_heartbeat.healthy is True and all(o.observed_flag_enabled is True and o.observed_flag_key == bucket.flag_key == cutover.flag_key and o.observed_routing_target == bucket.routing_target == cutover.routing_target for o in bucket.flag_routing_evidence)
    return slo_ok, issues
def _load_bucket_clock(ctx: S16CheckContext, bucket_locator: object, *, outer_upper_us: int | None, max_eval_us: int | None, label: str, strict_clock: bool = False) -> tuple[StabilizationHourBucket, ArtifactLocator, BoundClock]:
    b_loc = _typed_locator(bucket_locator, field_name=f"{label}_locator", expected_type=StabilizationHourBucket.SCHEMA)
    bucket = ctx.model(b_loc, StabilizationHourBucket, label=label)
    same_locator(bucket.locator(), b_loc, field_name=f"{label}.locator")
    ctx.require_signer(bucket, "monitoring_verifier", label=label)
    b_clk = (authenticate_bound_clock if strict_clock else authenticate_s16_bound_clock)(ctx, bucket.clock_attestation_locator, bucket.evaluated_at_utc, label=label)  # type: ignore[arg-type]
    if outer_upper_us is not None and b_clk.timestamp_us > outer_upper_us: raise ClosedValidationError(f"{label}.evaluated_at_utc: later than caller clock upper bound")
    if max_eval_us is not None and b_clk.timestamp_us > max_eval_us: raise ClosedValidationError(f"{label}.evaluated_at_utc: later than max bound")
    return bucket, b_loc, b_clk
def verify_bucket_in_context(ctx: S16CheckContext, bucket_locator: object, cutover: CutoverExecutionResult, cut_loc: ArtifactLocator, *, expected_index: int | None, outer_upper_us: int | None, max_eval_us: int | None, require_healthy: bool, label: str, preloaded: tuple[StabilizationHourBucket, ArtifactLocator, BoundClock] | None = None) -> tuple[StabilizationHourBucket, ArtifactLocator, BoundClock, bool, bool]:
    bucket, b_loc, b_clk = preloaded or _load_bucket_clock(ctx, bucket_locator, outer_upper_us=outer_upper_us, max_eval_us=max_eval_us, label=label)
    for idx, obs in enumerate(bucket.flag_routing_evidence): authenticate_s16_bound_clock(ctx, obs.clock_attestation_locator, obs.observed_at_utc, label=f"{label}.flag_routing_evidence[{idx}]")  # type: ignore[arg-type]
    authenticate_s16_bound_clock(ctx, bucket.monitor_heartbeat.clock_attestation_locator, bucket.monitor_heartbeat.heartbeat_at_utc, label=f"{label}.monitor_heartbeat")  # type: ignore[arg-type]
    if expected_index is not None:
        require_equal(bucket.bucket_index, expected_index, field_name=f"{label}.bucket_index")
        exp_start, exp_end = compute_stabilization_bucket_window(cutover.effective_cutover_at_utc, expected_index)
        require_equal(bucket.bucket_start_at_utc, exp_start, field_name=f"{label}.bucket_start_at_utc")
        require_equal(bucket.bucket_end_at_utc, exp_end, field_name=f"{label}.bucket_end_at_utc")
    slo_ok, parity_issues = _recompute_bucket_slo_and_parity(bucket, cutover, cut_loc)
    identity_ok = not parity_issues
    if require_healthy and (not identity_ok or not slo_ok): raise ClosedValidationError(f"{label}: {'cutover identity mismatch in ' + repr(parity_issues) if not identity_ok else 'recomputed stabilization SLO failed'}")
    return bucket, b_loc, b_clk, slo_ok, identity_ok
def verify_stabilization_hour_bucket(*, store: CellObjectStorePort, bucket_locator: ArtifactLocator, cutover_effect_proof_locator: ArtifactLocator, cutover_execution_result_locator: ArtifactLocator | None = None, clock: ClockAttestation | None = None, previous_clock: ClockAttestation | None = None, role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None, shadow_operator_key_ids: Mapping[str, str] | None = None, shadow_effect_key_ids: Mapping[str, str] | None = None, cert_7b_role_key_ids: Mapping[str, str] | None = None, cert_7b_algorithm_digests: Mapping[str, str] | None = None, expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity | None = None, expected_validator_identity: ExpectedValidatorIdentity | None = None, signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False, expected_clock_key_id: str | None = None, routing_analyzer: ConsumerRoutingAnalyzerPort | None = None, require_healthy: bool = True) -> VerifiedStabilizationBucket:
    """Verify one `stabilization_hour_bucket/v1` against its cutover identity, 4 clocks and SLO."""
    if type(require_healthy) is not bool: raise ClosedValidationError("require_healthy: expected bool")
    ctx = make_s16_check_context(store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id, required_roles=S16_STABILIZATION_ROLE_KEYS, rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids, cert_7b_role_key_ids=cert_7b_role_key_ids, cert_7b_algorithm_digests=cert_7b_algorithm_digests, expected_gate4_verifier_identity=expected_gate4_verifier_identity, expected_validator_identity=expected_validator_identity, routing_analyzer=routing_analyzer)
    bounds = outer_clock_bounds(ctx, clock, previous_clock)  # type: ignore[arg-type]
    outer_up = None if bounds is None else bounds[1]
    preloaded = _load_bucket_clock(ctx, bucket_locator, outer_upper_us=outer_up, max_eval_us=None, label="stabilization_hour_bucket", strict_clock=True)
    cutover, cut_loc, proof_loc, _, _, _ = verify_s16_cutover_chain(ctx, cutover_effect_proof_locator, cutover_execution_result_locator, max_proof_verified_us=preloaded[2].timestamp_us, label="stabilization_hour_bucket")
    bucket, b_loc, b_clk, slo_ok, identity_ok = verify_bucket_in_context(ctx, bucket_locator, cutover, cut_loc, expected_index=None, outer_upper_us=outer_up, max_eval_us=None, require_healthy=require_healthy, label="stabilization_hour_bucket", preloaded=preloaded)
    return VerifiedStabilizationBucket(bucket, b_loc, cutover, cut_loc, proof_loc, slo_ok, identity_ok, b_clk.lower_us, b_clk.upper_us, ctx.all_pinned())


def _check_inc_subj_fields(subj: IncidentRollbackTarget, parsed: Any) -> None:
    for name in ("migration_run_context_locator", "cutover_effect_proof_locator", "cutover_execution_result_locator", "cutover_execution_result_digest", "tripartite_cutover_digest", "effective_cutover_at_utc", "disqualifying_evidence_locators", "rollback_prestate_locator", "consumer_repository", "consumer_commit_sha", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "flag_key", "routing_target"):
        _same_val(getattr(subj, name), getattr(parsed, name), field_name=f"incident_rollback.subject.{name}")


def _verify_auth_cutover_link(ctx: S16CheckContext, subj: IncidentRollbackTarget, iss_us: int, pre_clk: BoundClock, cut_pins: tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator], *, label: str) -> None:
    cutover, cut_loc, proof_loc = cut_pins
    require_equal(subj.cutover_execution_result_digest, subj.cutover_execution_result_locator.content_digest, field_name=f"{label}.auth.cut_digest")
    if canonicalize_jcs(subj.cutover_execution_result_locator.to_dict()) == canonicalize_jcs(cut_loc.to_dict()):
        same_locator(subj.cutover_effect_proof_locator, proof_loc, field_name=f"{label}.auth.cut_proof")
        for nm in (*_BUCKET_IDENTITY_FIELDS, "consumer_repository", "consumer_commit_sha"): _same_val(getattr(subj, nm), getattr(cutover, nm), field_name=f"{label}.auth.{nm}")
        return
    if canonicalize_jcs(subj.cutover_effect_proof_locator.to_dict()) == canonicalize_jcs(proof_loc.to_dict()): raise ClosedValidationError(f"{label}.auth.cut_proof: earlier cutover cannot reuse current cutover proof")
    ecut, _, _, _, _, epre_clk = verify_s16_cutover_chain(ctx, subj.cutover_effect_proof_locator, subj.cutover_execution_result_locator, max_proof_verified_us=iss_us, label=f"{label}.earlier_cutover")
    for nm in (*_BUCKET_IDENTITY_FIELDS, "consumer_repository", "consumer_commit_sha"): _same_val(getattr(subj, nm), getattr(ecut, nm), field_name=f"{label}.auth.{nm}")
    if pre_clk.lower_us < epre_clk.upper_us: raise ClosedValidationError(f"{label}.prestate: must not precede earlier cutover")

def _verify_typed_inc_auth(ctx: S16CheckContext, auth_loc: ArtifactLocator, run_loc: ArtifactLocator, expected_cut_loc: ArtifactLocator | None, cut_pins: tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator], *, label: str) -> tuple[Mapping[str, Any], IncidentRollbackTarget, int, int, BoundClock]:
    auth = ctx.load_dict(auth_loc, AuthorizationReceipt.SCHEMA, AuthorizationReceipt.CORE_KEYS, label=f"{label}.auth")
    ctx.require_dict_signer(auth, "incident_rollback_authorizer", label=f"{label}.auth", pins="incident_role_key_ids")
    require_equal(auth["action"], INCIDENT_ROLLBACK_ACTION, field_name=f"{label}.auth.action")
    require_equal(auth["dag_slot"], INCIDENT_ROLLBACK_DAG_SLOT, field_name=f"{label}.auth.dag_slot")
    same_locator(ArtifactLocator.from_dict(auth["migration_run_context_locator"], expected_type=RUN_CONTEXT_SCHEMA), run_loc, field_name=f"{label}.auth.run")
    subj = IncidentRollbackTarget.from_dict(auth["subject"])
    if expected_cut_loc is not None: same_locator(subj.cutover_execution_result_locator, expected_cut_loc, field_name=f"{label}.auth.cutover")
    iss_us, unt_us = _ts_us(auth["issued_at_utc"], field_name=f"{label}.auth.issued_at_utc"), _ts_us(auth["valid_until_utc"], field_name=f"{label}.auth.valid_until_utc")
    if iss_us >= unt_us: raise ClosedValidationError(f"{label}.auth.valid_until_utc: must exceed issued_at_utc")
    preds = (subj.cutover_effect_proof_locator, subj.cutover_execution_result_locator, subj.rollback_prestate_locator, *subj.disqualifying_evidence_locators)
    if require_exact_predecessors(auth, preds, label=f"{label}.auth") != {canonicalize_jcs(p.to_dict()) for p in preds}:
        raise ClosedValidationError(f"{label}.auth.predecessor_locators: unexpected predecessor locator")
    pre = ctx.model(subj.rollback_prestate_locator, RollbackPrestateRecord, label=f"{label}.prestate")
    ctx.require_signer(pre, "rollback_verifier", label=f"{label}.prestate", pins="incident_role_key_ids")
    require_equal(pre.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"{label}.prestate.rollback_mode")
    for nm in ("migration_run_context_locator", "consumer_repository", "consumer_commit_sha", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "routing_target"):
        _same_val(getattr(pre, nm), getattr(subj, nm), field_name=f"{label}.prestate.{nm}")
    if pre.flag_readback_probe.flag_key != subj.flag_key or pre.flag_readback_probe.observed_enabled is not True: raise ClosedValidationError(f"{label}.prestate.flag_readback_probe: mismatch")
    for d_i, d_l in enumerate(subj.disqualifying_evidence_locators): ctx.load_dict(d_l, d_l.artifact_type, None, label=f"{label}.disq[{d_i}]")
    pre_clk = authenticate_s16_bound_clock(ctx, pre.clock_attestation_locator, pre.recorded_at_utc, label=f"{label}.prestate")  # type: ignore[arg-type]
    if pre_clk.upper_us >= iss_us: raise ClosedValidationError(f"{label}.prestate.recorded_at_utc: must precede authorization.issued_at_utc")
    _verify_auth_cutover_link(ctx, subj, iss_us, pre_clk, cut_pins, label=label)
    return auth, subj, iss_us, unt_us, pre_clk

def _resolve_incident_ep(ctx: S16CheckContext, loc: ArtifactLocator, ep_by_res: Mapping[bytes, ArtifactLocator], run_jcs: bytes, *, label: str) -> tuple[Any, ArtifactLocator, tuple[int, int], IncidentRollbackResult]:
    if loc.artifact_type == EffectProof.SCHEMA:
        ep = ctx.load_dict(loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=label)
        if canonicalize_jcs(ep["migration_run_context_locator"]) != run_jcs: raise ClosedValidationError(f"{label}: migration_run_context_locator mismatch")
        parsed = res_obj = ctx.model(ArtifactLocator.from_dict(ep["action_result_locator"], expected_type=IncidentRollbackResult.SCHEMA), IncidentRollbackResult, label=f"{label}.result")
        ep_loc = loc
    elif loc.artifact_type == IncidentRollbackResult.SCHEMA:
        parsed = res_obj = ctx.model(loc, IncidentRollbackResult, label=label)
        ep_loc = ep_by_res.get(canonicalize_jcs(loc.to_dict()))
        if ep_loc is None: raise ClosedValidationError(f"{label}: incomplete incident rollback result missing EffectProof")
    elif loc.artifact_type == IncidentRollbackReceipt.SCHEMA:
        parsed = ctx.model(loc, IncidentRollbackReceipt, label=label)
        res_obj = ctx.model(parsed.incident_rollback_result_locator, IncidentRollbackResult, label=f"{label}.result")
        same_locator(res_obj.locator(), parsed.incident_rollback_result_locator, field_name=f"{label}.result.locator")
        ep_loc = parsed.incident_rollback_effect_proof_locator
        ep = ctx.load_dict(ep_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=f"{label}.effect_proof")
        same_locator(ArtifactLocator.from_dict(ep["action_result_locator"], expected_type=IncidentRollbackResult.SCHEMA), res_obj.locator(), field_name=f"{label}.effect_proof.action_result_locator")
    else: raise ClosedValidationError(f"{label}: unsupported schema {loc.artifact_type!r}")
    ctx.require_signer(res_obj, "rollback_executor", label=f"{label}.result", pins="incident_role_key_ids")
    ep_keys = ctx.effect_keys(_INC_EXEMPT_EFFECT_ROLES)
    proof, _, _ = verify_non_pr4_four_record_effect_proof(store=ctx.store, effect_proof_locator=ep_loc, expected_action=INCIDENT_ROLLBACK_ACTION, expected_dag_slot=INCIDENT_ROLLBACK_DAG_SLOT, expected_result_schema=IncidentRollbackResult.SCHEMA, expected_result_locator=res_obj.locator(), subject_validator=lambda s: validate_incident_rollback_target_subject(s, res_obj), signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ep_keys, allow_unpinned=ctx.allow_unpinned)
    exec_doc = chain_record(ctx, proof, "execution_locator", ExecutionReceipt, label=label)  # type: ignore[arg-type]
    if ep_keys is None:
        ctx.require_dict_signer(proof, "readiness_builder", label=f"{label}.effect_proof")
        ctx.require_dict_signer(exec_doc, "rollback_executor", label=f"{label}.rollback_executor", pins="incident_role_key_ids")
        for k_l, cls_r, r_r, p_n in (("authorization_locator", AuthorizationReceipt, "incident_rollback_authorizer", "incident_role_key_ids"), ("reservation_locator", AuthorizationReservationRecord, "reservation_service", "role_key_ids"), ("consumption_locator", AuthorizationConsumptionRecord, "consumption_ledger", "role_key_ids")): ctx.require_dict_signer(chain_record(ctx, proof, k_l, cls_r, label=label), r_r, label=f"{label}.{r_r}", pins=p_n)  # type: ignore[arg-type]
    ep_auth = ArtifactLocator.from_dict(proof["authorization_locator"], expected_type=AuthorizationReceipt.SCHEMA)
    ep_exec_us, ep_ver_us = _ts_us(exec_doc["executed_at_utc"], field_name=f"{label}.executed_at_utc"), _ts_us(proof["verified_at_utc"], field_name=f"{label}.verified_at_utc")
    return parsed, ep_auth, (ep_exec_us, ep_ver_us), res_obj

def _incident_exempt_after_auth(ctx: S16CheckContext, loc: ArtifactLocator, jcs_pins: tuple[bytes, bytes], cut_pins: tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator], ep_by_res: Mapping[bytes, ArtifactLocator], window: tuple[int, int], *, label: str) -> bool:
    run_jcs, cut_jcs = jcs_pins
    parsed, ep_auth, (ep_exec_us, ep_ver_us), res_obj = _resolve_incident_ep(ctx, loc, ep_by_res, run_jcs, label=label)
    ctx.require_signer(parsed, "rollback_executor" if parsed.SCHEMA == IncidentRollbackResult.SCHEMA else "rollback_verifier", label=label, pins="incident_role_key_ids")
    if canonicalize_jcs(parsed.migration_run_context_locator.to_dict()) != run_jcs: raise ClosedValidationError(f"{label}: migration_run_context_locator mismatch")
    res_clk = authenticate_s16_bound_clock(ctx, parsed.clock_attestation_locator, parsed.completed_at_utc, label=label)  # type: ignore[arg-type]
    tog_loc = parsed.toggle_event_locator if hasattr(parsed, "toggle_event_locator") else parsed.rollback_toggle_event_locator
    recs, clks = [], []
    for cls, ev_loc, role, attr in ((RollbackToggleEvent, tog_loc, "toggle_executor", "toggled_at_utc"), (FeatureFlagAckRecord, parsed.feature_flag_ack_locator, "hermes_runtime", "acked_at_utc"), (RollbackDrainRecord, parsed.rollback_drain_locator, "routing_runtime", "drained_at_utc"), (FeatureFlagReadbackRecord, parsed.feature_flag_readback_locator, "hermes_runtime", "readback_at_utc")):
        ev = ctx.model(ev_loc, cls, label=f"{label}.{cls.__name__}")
        ctx.require_signer(ev, role, label=f"{label}.{cls.__name__}", pins="incident_role_key_ids")
        require_equal(ev.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"{label}.{cls.__name__}.rollback_mode")
        same_locator(ev.migration_run_context_locator, parsed.migration_run_context_locator, field_name=f"{label}.{cls.__name__}.run")
        clks.append(authenticate_s16_bound_clock(ctx, ev.clock_attestation_locator, getattr(ev, attr), label=f"{label}.{cls.__name__}"))  # type: ignore[arg-type]
        recs.append(ev)
    tog, ack, drn, rbk = recs
    if ep_auth != tog.authorization_locator or ack.toggle_event_locator != tog_loc or drn.toggle_event_locator != tog_loc or rbk.drain_record_locator != parsed.rollback_drain_locator or tuple(ack.observed_boundary_query_ids) != tuple(tog.boundary_query_ids) or any((o.flag_key, o.routing_target) != (res_obj.flag_key, res_obj.routing_target) for o in (tog, ack, rbk)):
        raise ClosedValidationError(f"{label}: broken incident event link or identity")
    _, subj, iss_us, unt_us, pre_clk = _verify_typed_inc_auth(ctx, tog.authorization_locator, res_obj.migration_run_context_locator, res_obj.cutover_execution_result_locator, cut_pins, label=label)
    _check_inc_subj_fields(subj, res_obj)
    if res_obj is not parsed:
        same_locator(parsed.rollback_toggle_event_locator, res_obj.toggle_event_locator, field_name=f"{label}.toggle_event_locator")
        for nm in ("migration_run_context_locator", "cutover_effect_proof_locator", "cutover_execution_result_locator", "cutover_execution_result_digest", "tripartite_cutover_digest", "effective_cutover_at_utc", "disqualifying_evidence_locators", "rollback_prestate_locator", "feature_flag_ack_locator", "rollback_drain_locator", "feature_flag_readback_locator", "final_flag_enabled", "write_plane_and_ibvi_ads_preserved", "effective_legacy_path_transition_at_utc"): _same_val(getattr(parsed, nm), getattr(res_obj, nm), field_name=f"{label}.{nm}")
    res_clk_o = res_clk if res_obj is parsed else authenticate_s16_bound_clock(ctx, res_obj.clock_attestation_locator, res_obj.completed_at_utc, label=f"{label}.result")  # type: ignore[arg-type]
    if res_obj is not parsed and (ep_ver_us > res_clk.lower_us or res_clk_o.upper_us > res_clk.lower_us): raise ClosedValidationError(f"{label}.completed_at_utc: precedes result completion or effect proof")
    eff_us, comp_us = _ts_us(parsed.effective_legacy_path_transition_at_utc, field_name="eff.ts"), res_clk.timestamp_us
    if not (pre_clk.upper_us < iss_us <= clks[0].timestamp_us <= clks[1].timestamp_us <= clks[2].timestamp_us <= eff_us <= clks[3].timestamp_us <= res_clk_o.timestamp_us <= comp_us) or clks[0].upper_us >= unt_us or ep_exec_us >= unt_us:
        raise ClosedValidationError(f"{label}: transition chronology or authorization validity violated")
    span_low, span_up = min(pre_clk.lower_us, iss_us, *(c.lower_us for c in (*clks, res_clk, res_clk_o))), max(iss_us, ep_exec_us, ep_ver_us, *(c.upper_us for c in (*clks, res_clk, res_clk_o)), eff_us)
    return span_low >= window[1] or (span_up < window[0] and canonicalize_jcs(res_obj.cutover_execution_result_locator.to_dict()) != cut_jcs)

_INC_EVENT_SPECS: Final[Mapping[str, tuple[type[Any], str, str, str]]] = MappingProxyType({
    RollbackToggleEvent.SCHEMA: (RollbackToggleEvent, "toggle_executor", "toggled_at_utc", "toggle_event_locator"), FeatureFlagAckRecord.SCHEMA: (FeatureFlagAckRecord, "hermes_runtime", "acked_at_utc", "feature_flag_ack_locator"),
    RollbackDrainRecord.SCHEMA: (RollbackDrainRecord, "routing_runtime", "drained_at_utc", "rollback_drain_locator"), FeatureFlagReadbackRecord.SCHEMA: (FeatureFlagReadbackRecord, "hermes_runtime", "readback_at_utc", "feature_flag_readback_locator"),
})

def _check_store_incident_event(ctx: S16CheckContext, ref: str, ev_loc: ArtifactLocator, schema: str, jcs_pins: tuple[bytes, bytes], cut_pins: tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator], window: tuple[int, int], ep_maps: tuple[Mapping[bytes, ArtifactLocator], Mapping[bytes, ArtifactLocator]]) -> None:
    run_jcs, cut_jcs = jcs_pins
    ep_by_res, ep_by_auth = ep_maps
    cls, role, ts_attr, res_attr = _INC_EVENT_SPECS[schema]
    ev = ctx.model(ev_loc, cls, label=f"store_event[{ref}]")
    ctx.require_signer(ev, role, label=f"store_event[{ref}]", pins="incident_role_key_ids")
    ev_clk = authenticate_s16_bound_clock(ctx, ev.clock_attestation_locator, getattr(ev, ts_attr), label=f"store_event[{ref}]")  # type: ignore[arg-type]
    drn = ctx.model(ev.drain_record_locator, RollbackDrainRecord, label=f"store_event[{ref}].drain") if schema == FeatureFlagReadbackRecord.SCHEMA else None
    if drn is not None:
        ctx.require_signer(drn, "routing_runtime", label=f"store_event[{ref}].drain", pins="incident_role_key_ids")
        require_equal(drn.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"store_event[{ref}].drain.rollback_mode")
        if canonicalize_jcs(drn.migration_run_context_locator.to_dict()) != run_jcs: raise ClosedValidationError(f"store_event[{ref}].drain: run mismatch")
    drn_clk = None if drn is None else authenticate_s16_bound_clock(ctx, drn.clock_attestation_locator, drn.drained_at_utc, label=f"store_event[{ref}].drain")  # type: ignore[arg-type]
    tog = ev if schema == RollbackToggleEvent.SCHEMA else ctx.model((drn or ev).toggle_event_locator, RollbackToggleEvent, label=f"store_event[{ref}].toggle")
    if tog is not ev: ctx.require_signer(tog, "toggle_executor", label=f"store_event[{ref}].toggle", pins="incident_role_key_ids")
    require_equal(tog.rollback_mode, INCIDENT_ROLLBACK_ACTION, field_name=f"store_event[{ref}].toggle.rollback_mode")
    if canonicalize_jcs(tog.migration_run_context_locator.to_dict()) != run_jcs: raise ClosedValidationError(f"store_event[{ref}].toggle: run mismatch")
    t_clk = ev_clk if tog is ev else authenticate_s16_bound_clock(ctx, tog.clock_attestation_locator, tog.toggled_at_utc, label=f"store_event[{ref}].toggle")  # type: ignore[arg-type]
    _, subj, iss_us, unt_us, pre_clk = _verify_typed_inc_auth(ctx, tog.authorization_locator, tog.migration_run_context_locator, None, cut_pins, label=f"store_event[{ref}]")
    bad_ack = schema == FeatureFlagAckRecord.SCHEMA and ((ev.flag_key, ev.routing_target) != (subj.flag_key, subj.routing_target) or tuple(ev.observed_boundary_query_ids) != tuple(tog.boundary_query_ids))
    if (tog.flag_key, tog.routing_target, tog.target_flag_enabled) != (subj.flag_key, subj.routing_target, False) or bad_ack or (schema == FeatureFlagReadbackRecord.SCHEMA and (ev.flag_key, ev.routing_target) != (subj.flag_key, subj.routing_target)): raise ClosedValidationError(f"store_event[{ref}]: incident event deviates from authorized target")
    if not (iss_us <= t_clk.timestamp_us <= (t_clk.timestamp_us if drn_clk is None else drn_clk.timestamp_us) <= ev_clk.timestamp_us) or t_clk.upper_us >= unt_us or (schema == FeatureFlagAckRecord.SCHEMA and ev_clk.upper_us >= unt_us): raise ClosedValidationError(f"store_event[{ref}]: event chronology or authorization validity violated")
    all_c = (pre_clk, ev_clk, t_clk, *(() if drn_clk is None else (drn_clk,)))
    if not (min(iss_us, *(c.lower_us for c in all_c)) >= window[1] or (max(iss_us, *(c.upper_us for c in all_c)) < window[0] and canonicalize_jcs(subj.cutover_execution_result_locator.to_dict()) != cut_jcs)): raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected in store at {ref}")
    if (ep_loc := ep_by_auth.get(canonicalize_jcs(tog.authorization_locator.to_dict()))) is None: raise ClosedValidationError(f"store_event[{ref}]: incomplete incident rollback event missing EffectProof")
    _, _, _, res_obj = _resolve_incident_ep(ctx, ep_loc, ep_by_res, run_jcs, label=f"store_event[{ref}].ep")
    same_locator(res_obj.toggle_event_locator, tog.locator(), field_name=f"store_event[{ref}].ep.toggle")
    same_locator(getattr(res_obj, res_attr), ev_loc, field_name=f"store_event[{ref}].ep.{res_attr}")
    if drn is not None: same_locator(res_obj.rollback_drain_locator, ev.drain_record_locator, field_name=f"store_event[{ref}].ep.drain")
    if not _incident_exempt_after_auth(ctx, ep_loc, jcs_pins, cut_pins, ep_by_res, window, label=f"store_event[{ref}].ep"): raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected in store at {ref}")


def _walk_ret_head_chain(ctx: S16CheckContext, head: RetentionRootSetHead, head_loc: ArtifactLocator, head_ts_us: int, run_jcs: bytes) -> list[tuple[ArtifactLocator, ArtifactLocator, RetentionRootSetHead]]:
    seen, live_jcs, cur, cur_loc, cur_ts, dropped, edges = {canonicalize_jcs(head_loc.to_dict())}, {canonicalize_jcs(r.to_dict()) for r in head.live_root_locators}, head, head_loc, head_ts_us, {}, []
    for _ in range(256):
        if cur.head_epoch == 0:
            for prl in dropped.values():
                if canonicalize_jcs(ctx.model(prl, RetentionRoot, label="retention_root_set_head.dropped_root").migration_run_context_locator.to_dict()) == run_jcs: raise ClosedValidationError("retention_root_set_head: same-run RetentionRoot released before completion")
            return edges
        pred_loc = _typed_locator(cur.predecessor_head_locator, field_name="retention_root_set_head.predecessor", expected_type=RetentionRootSetHead.SCHEMA)
        if (pk := canonicalize_jcs(pred_loc.to_dict())) in seen: raise ClosedValidationError("retention_root_set_head: predecessor cycle")
        seen.add(pk)
        edges.append((pred_loc, cur_loc, cur))
        pred = ctx.model(pred_loc, RetentionRootSetHead, label="retention_root_set_head.predecessor")
        same_locator(pred.locator(), pred_loc, field_name="retention_root_set_head.predecessor.locator")
        ctx.require_signer(pred, "retention_root_set_service", label="retention_root_set_head.predecessor", pins="retention_role_key_ids")
        pred_ts = _ts_us(pred.issued_at_utc, field_name="retention_root_set_head.predecessor.issued_at_utc")
        if pred.cell_ref != cur.cell_ref or pred.head_epoch != cur.head_epoch - 1 or pred_ts > cur_ts: raise ClosedValidationError("retention_root_set_head: predecessor lineage continuity violated")
        for prl in pred.live_root_locators:
            if (prk := canonicalize_jcs(prl.to_dict())) not in live_jcs: dropped[prk] = prl
        cur, cur_loc, cur_ts = pred, pred_loc, pred_ts
    raise ClosedValidationError("retention_root_set_head: predecessor chain exceeds max depth")
def _verify_completion_retention_head(ctx: S16CheckContext, head_locator: object, cutover: CutoverExecutionResult, rec_loc: ArtifactLocator, rec_ts_us: int, obs_locs: tuple[ArtifactLocator, ...], store_refs: frozenset[str], window: tuple[int, int], outer_up: int | None) -> None:
    if head_locator is None:
        if ctx.require_signed and not ctx.allow_unpinned: raise ClosedValidationError("retention_root_set_head_locator: required when require_signed=True and allow_unpinned=False")
        return
    head_loc = _typed_locator(head_locator, field_name="retention_root_set_head_locator", expected_type=RetentionRootSetHead.SCHEMA)
    head = ctx.model(head_loc, RetentionRootSetHead, label="retention_root_set_head")
    same_locator(head.locator(), head_loc, field_name="retention_root_set_head.locator")
    ctx.require_signer(head, "retention_root_set_service", label="retention_root_set_head", pins="retention_role_key_ids")
    head_ts_us = _ts_us(head.issued_at_utc, field_name="retention_root_set_head.issued_at_utc")
    if head.head_epoch < 1 or head_ts_us < window[1] or head_ts_us < rec_ts_us or (outer_up is not None and head_ts_us > outer_up): raise ClosedValidationError("retention_root_set_head: head_epoch < 1, precedes completion/window, or exceeds outer clock")
    run_jcs = canonicalize_jcs(cutover.migration_run_context_locator.to_dict())
    chain_edges = _walk_ret_head_chain(ctx, head, head_loc, head_ts_us, run_jcs)
    comp_jcs, same_run_roots = canonicalize_jcs(rec_loc.to_dict()), []
    for idx, r_loc in enumerate(head.live_root_locators):
        root = ctx.model(r_loc, RetentionRoot, label=f"retention_root[{idx}]")
        same_locator(root.locator(), r_loc, field_name=f"retention_root[{idx}].locator")
        ctx.require_signer(root, "retention_authority", label=f"retention_root[{idx}]", pins="retention_role_key_ids")
        require_equal(root.cell_ref, head.cell_ref, field_name=f"retention_root[{idx}].cell_ref")
        r_ts = _ts_us(root.created_at_utc, field_name=f"retention_root[{idx}].created_at_utc")
        if r_ts > head_ts_us or (canonicalize_jcs(root.target_artifact_locator.to_dict()) == comp_jcs and r_ts < rec_ts_us): raise ClosedValidationError(f"retention_root[{idx}].created_at_utc: invalid chronology vs completion or head")
        verify_retention_root(root, store=ctx.store, parquet_codec=ctx.parquet_codec, require_signed=ctx.require_signed)
        if canonicalize_jcs(root.migration_run_context_locator.to_dict()) == run_jcs: same_run_roots.append(root)
    same_run_refs = {ref for r in same_run_roots for ref in r.pinned_object_refs}
    if not any(canonicalize_jcs(r.target_artifact_locator.to_dict()) == comp_jcs for r in same_run_roots) or not same_run_refs.issubset(store_refs): raise ClosedValidationError("retention_root_set_head: missing live same-run completion root or pinned store ref")
    if any(obs.object_ref not in same_run_refs for obs in obs_locs): raise ClosedValidationError("observed_incident_rollback_locators: not pinned under live same-run RetentionRoot")
    _verify_incident_checkpoint_retained_proofs(ctx.store, obs_locs, label="observed_incident_rollback_locators")
    verify_completion_retention_cas_proofs(ctx, head, head_loc, chain_edges, store_refs, outer_up)
def _check_store_scan_ref(ctx: S16CheckContext, ref: str, cut_pins: tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator], ep_maps: tuple[Mapping[bytes, ArtifactLocator], Mapping[bytes, ArtifactLocator]], jcs_pins: tuple[bytes, bytes, frozenset[bytes]], window: tuple[int, int], *, events_pass: bool = False) -> None:
    cutover, cut_loc, _ = cut_pins; ep_by_res, _ = ep_maps; run_jcs, cut_jcs, selected_jcs = jcs_pins; raw = ctx.store.get_bytes(ref)
    if not raw.startswith(b"{") or all(m not in raw for m in (b'"$schema":"smart_ads/incident_rollback_', b'"action":"incident_rollback"', b'"$schema":"smart_ads/stabilization_hour_bucket/v1"', b'"$schema":"smart_ads/rollback_toggle_event/v1"', b'"$schema":"smart_ads/feature_flag_ack_record/v1"', b'"$schema":"smart_ads/rollback_drain_record/v1"', b'"$schema":"smart_ads/feature_flag_readback_record/v1"')): return
    try: doc = loads_strict_json(raw)
    except (ClosedValidationError, UnicodeDecodeError, ValueError): return
    if not isinstance(doc, Mapping) or type(schema := doc.get("$schema")) is not str: return
    if events_pass:
        if schema in _INC_EVENT_SPECS and doc.get("rollback_mode") == INCIDENT_ROLLBACK_ACTION and isinstance((dr := doc.get("migration_run_context_locator")), Mapping) and canonicalize_jcs(dr) == run_jcs:
            _check_store_incident_event(ctx, ref, ArtifactLocator.for_canonical_bytes(str(schema), raw), str(schema), (run_jcs, cut_jcs), cut_pins, window, ep_maps)
    elif schema == StabilizationHourBucket.SCHEMA and isinstance((dc := doc.get("cutover_execution_result_locator")), Mapping) and canonicalize_jcs(dc) == cut_jcs and canonicalize_jcs(ArtifactLocator.for_canonical_bytes(StabilizationHourBucket.SCHEMA, raw).to_dict()) not in selected_jcs:
        cand_b = ctx.model(ArtifactLocator.for_canonical_bytes(StabilizationHourBucket.SCHEMA, raw), StabilizationHourBucket, label=f"store_bucket[{ref}]")
        ctx.require_signer(cand_b, "monitoring_verifier", label=f"store_bucket[{ref}]")
        slo_ok, parity_issues = _recompute_bucket_slo_and_parity(cand_b, cutover, cut_loc)
        if not slo_ok or parity_issues: raise ClosedValidationError(f"stabilization_period_completion_record: disqualifying bucket detected in store at {ref}")
    elif (schema in (IncidentRollbackResult.SCHEMA, IncidentRollbackReceipt.SCHEMA) or (schema == EffectProof.SCHEMA and doc.get("action") == INCIDENT_ROLLBACK_ACTION)) and isinstance((dr := doc.get("migration_run_context_locator")), Mapping) and canonicalize_jcs(dr) == run_jcs:
        if not _incident_exempt_after_auth(ctx, ArtifactLocator.for_canonical_bytes(str(schema), raw), (run_jcs, cut_jcs), cut_pins, ep_by_res, window, label=f"store_incident[{ref}]"): raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected in store at {ref}")
def _check_no_incident_rollback(ctx: S16CheckContext, observed: object, cut_pins: tuple[CutoverExecutionResult, ArtifactLocator, ArtifactLocator], selected_jcs: frozenset[bytes], window: tuple[int, int]) -> tuple[tuple[ArtifactLocator, ...], frozenset[str]]:
    if isinstance(observed, (str, bytes, Mapping)) or not isinstance(observed, Sequence): raise ClosedValidationError("observed_incident_rollback_locators: expected sequence of ArtifactLocator")
    iter_fn = getattr(ctx.store, "iter_object_refs", None)
    if not callable(iter_fn): raise ClosedValidationError("stabilization_period_completion_record: store must support iter_object_refs() for complete incident scan")
    cutover, cut_loc, _ = cut_pins
    run_jcs, cut_jcs = canonicalize_jcs(cutover.migration_run_context_locator.to_dict()), canonicalize_jcs(cut_loc.to_dict())
    refs, ep_by_res, ep_by_auth = tuple(iter_fn()), {}, {}
    for ref in refs:
        raw = ctx.store.get_bytes(ref)
        if raw.startswith(b"{") and b'"action":"incident_rollback"' in raw and b'"$schema":"smart_ads/effect_proof/v1"' in raw:
            try: d = loads_strict_json(raw)
            except (ClosedValidationError, UnicodeDecodeError, ValueError): continue
            if isinstance(d, Mapping) and d.get("$schema") == EffectProof.SCHEMA and d.get("action") == INCIDENT_ROLLBACK_ACTION and isinstance((ar := d.get("action_result_locator")), Mapping) and isinstance((mr := d.get("migration_run_context_locator")), Mapping) and canonicalize_jcs(mr) == run_jcs:
                ep_l = ArtifactLocator.for_canonical_bytes(EffectProof.SCHEMA, raw)
                ep_by_res.setdefault(canonicalize_jcs(ar), ep_l)
                if isinstance((al := d.get("authorization_locator")), Mapping): ep_by_auth.setdefault(canonicalize_jcs(al), ep_l)
    locs = tuple(_typed_locator(item, field_name=f"observed_incident_rollback_locators[{idx}]") for idx, item in enumerate(observed))
    for idx, loc in enumerate(locs):
        if not _incident_exempt_after_auth(ctx, loc, (run_jcs, cut_jcs), cut_pins, ep_by_res, window, label=f"observed_incident[{idx}]"): raise ClosedValidationError(f"stabilization_period_completion_record: incident rollback detected at observed[{idx}]")
    for ep_pass in (False, True):
        for ref in refs: _check_store_scan_ref(ctx, ref, cut_pins, (ep_by_res, ep_by_auth), (run_jcs, cut_jcs, selected_jcs), window, events_pass=ep_pass)
    return locs, frozenset(refs)
def verify_stabilization_period_completion(*, store: EnumerableCellObjectStorePort, completion_locator: ArtifactLocator, observed_incident_rollback_locators: Sequence[ArtifactLocator], cutover_effect_proof_locator: ArtifactLocator | None = None, clock: ClockAttestation | None = None, previous_clock: ClockAttestation | None = None, role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None, shadow_operator_key_ids: Mapping[str, str] | None = None, shadow_effect_key_ids: Mapping[str, str] | None = None, cert_7b_role_key_ids: Mapping[str, str] | None = None, cert_7b_algorithm_digests: Mapping[str, str] | None = None, incident_role_key_ids: Mapping[str, str] | None = None, retention_role_key_ids: Mapping[str, str] | None = None, retention_root_set_head_locator: ArtifactLocator | None = None, expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity | None = None, expected_validator_identity: ExpectedValidatorIdentity | None = None, signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False, expected_clock_key_id: str | None = None, routing_analyzer: ConsumerRoutingAnalyzerPort | None = None) -> VerifiedStabilizationCompletion:
    """Verify `stabilization_period_completion_record/v1` across all 336 contiguous buckets and explicit rollback check."""
    if not isinstance(store, EnumerableCellObjectStorePort) or not callable(getattr(store, "iter_object_refs", None)): raise ClosedValidationError("stabilization_period_completion_record: store must implement EnumerableCellObjectStorePort (iter_object_refs)")
    ctx = make_s16_check_context(store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id, required_roles=S16_STABILIZATION_ROLE_KEYS, rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids, shadow_effect_key_ids=shadow_effect_key_ids, cert_7b_role_key_ids=cert_7b_role_key_ids, cert_7b_algorithm_digests=cert_7b_algorithm_digests, incident_role_key_ids=incident_role_key_ids, require_incident_roles=True, retention_role_key_ids=retention_role_key_ids, require_retention_roles=True, expected_gate4_verifier_identity=expected_gate4_verifier_identity, expected_validator_identity=expected_validator_identity, routing_analyzer=routing_analyzer)
    bounds, rec_loc = outer_clock_bounds(ctx, clock, previous_clock), _typed_locator(completion_locator, field_name="completion_locator", expected_type=StabilizationPeriodCompletionRecord.SCHEMA)  # type: ignore[arg-type]
    record = ctx.model(rec_loc, StabilizationPeriodCompletionRecord, label="stabilization_period_completion_record")
    same_locator(record.locator(), rec_loc, field_name="stabilization_period_completion_record.locator")
    ctx.require_signer(record, "stabilization_verifier", label="stabilization_period_completion_record")
    if cutover_effect_proof_locator is not None: same_locator(record.cutover_effect_proof_locator, _typed_locator(cutover_effect_proof_locator, field_name="cutover_effect_proof_locator", expected_type=EffectProof.SCHEMA), field_name="cutover_effect_proof_locator")
    rec_clk = authenticate_bound_clock(ctx, record.clock_attestation_locator, record.completed_at_utc, label="stabilization_period_completion_record")  # type: ignore[arg-type]
    if bounds is not None and rec_clk.timestamp_us > bounds[1]: raise ClosedValidationError("stabilization_period_completion_record.completed_at_utc: later than caller clock upper bound")
    cutover, cut_loc, proof_loc, _, _, _ = verify_s16_cutover_chain(ctx, record.cutover_effect_proof_locator, record.cutover_execution_result_locator, max_proof_verified_us=rec_clk.timestamp_us, label="stabilization_period_completion_record")
    for name in _BUCKET_IDENTITY_FIELDS: _same_val(getattr(record, name), getattr(cutover, name), field_name=f"stabilization_period_completion_record.{name}")
    require_equal(record.coverage_start_at_utc, cutover.effective_cutover_at_utc, field_name="stabilization_period_completion_record.coverage_start_at_utc")
    require_equal(record.coverage_end_at_utc, compute_stabilization_coverage_end_utc(cutover.effective_cutover_at_utc), field_name="stabilization_period_completion_record.coverage_end_at_utc")
    outer_up = None if bounds is None else bounds[1]
    for idx, b_loc in enumerate(record.bucket_locators): verify_bucket_in_context(ctx, b_loc, cutover, cut_loc, expected_index=idx, outer_upper_us=outer_up, max_eval_us=rec_clk.timestamp_us, require_healthy=True, label=f"stabilization_period_completion_record.bucket[{idx}]")
    window = (_ts_us(record.coverage_start_at_utc, field_name="coverage_start_at_utc"), _ts_us(record.coverage_end_at_utc, field_name="coverage_end_at_utc"))
    obs_locs, store_refs = _check_no_incident_rollback(ctx, observed_incident_rollback_locators, (cutover, cut_loc, proof_loc), frozenset(canonicalize_jcs(b_loc.to_dict()) for b_loc in record.bucket_locators), window)
    _verify_completion_retention_head(ctx, retention_root_set_head_locator, cutover, rec_loc, rec_clk.timestamp_us, obs_locs, store_refs, window, outer_up)
    return VerifiedStabilizationCompletion(record, rec_loc, cutover, cut_loc, proof_loc, STABILIZATION_BUCKET_COUNT, rec_clk.lower_us, rec_clk.upper_us, ctx.all_pinned(inc=True, ret=True))
__all__ = ["S16CheckContext", "S16_COMPLETION_RETENTION_ROLE_KEYS", "S16_INCIDENT_EXEMPTION_ROLE_KEYS", "S16_STABILIZATION_ROLE_KEYS", "VerifiedStabilizationBucket", "VerifiedStabilizationCompletion", "make_s16_check_context", "verify_bucket_in_context", "verify_s16_cutover_chain", "verify_stabilization_hour_bucket", "verify_stabilization_period_completion"]
