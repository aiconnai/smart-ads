"""Store-backed Gate-4 verification-record and cutover-execution verifiers (Subprojeto 15; ADR-0001 §§12.3, 12.6–12.7;
Spec v3 §§3.1, 3.5).

`verify_gate4_verification_record` authenticates the Gate-4 freshness profile and the strictly non-authorizing
verification record with its clock, independently re-verifies the readiness attestation (and so the manifest
validation and full manifest), re-resolves the live-certification head / certificate and legacy seam release with
byte-identical continuity, and enforces M4 verifier identity, M7 certificate cover, the exact derived ``valid_until``
and the sorted 10-locator resolved input set. `verify_cutover_execution_result` verifies the S13 non-PR4
`cutover_execution` chain over its `cutover_target`, re-runs the Gate-4 verifier, requires a distinct human
authorization, a fresh pre-I/O consumer deployment readback (M6), explicit three-way parity (M10) and the M8
two-boundary freshness / continuity rechecks; the fresh readback is tied to the slot-8 deployment result (M-2). All 16
S15 roles are pinned pairwise distinct (B6/M11) plus the 3 7B pins (M-3), and signed, pinned runs require the re-resolved
live certification (M-1). Rejections raise ``ClosedValidationError``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Literal

from smart_ads.application.consumer_verification import verify_consumer_deployment_readback
from smart_ads.application.gate3_verification import verify_clock_monotonicity
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _ts_us
from smart_ads.application.readiness_attestation_verification import (
    VerifiedReadinessAttestation, chain_record, outer_clock_bounds, verify_readiness_attestation_in_context,
)
from smart_ads.application.readiness_manifest_slots import (
    S15_MANIFEST_ROLE_KEYS, S15CheckContext, VerifiedLiveCertBundle, make_s15_check_context, require_exact_predecessors,
    verify_live_certification_head_chain,
)
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity, ManifestReplayInputs
from smart_ads.application.readiness_manifest_verification import require_resolved_live_certification
from smart_ads.application.rollback_drill_checks import BoundClock, authenticate_bound_clock, require_equal, same_locator
from smart_ads.contracts.consumer import ConsumerDeploymentReadback
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt
from smart_ads.contracts.effects import _typed_locator, sort_artifact_locators
from smart_ads.contracts.gate4_cutover import GATE4_MAXIMUM_AGE_SECONDS, GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.gate4_cutover import CutoverExecutionResult, CutoverTarget, Gate4FreshnessProfile, Gate4VerificationRecord
from smart_ads.contracts.gate4_cutover import compute_gate4_valid_until_utc, validate_cutover_target_subject
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping, validate_sha256_prefixed
from smart_ads.contracts.seam import LegacySeamRelease
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, ShadowModeActivationResult
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort

# Strictly namespaced Gate-4 / cutover signer roles (Spec v3 §3.1).
S15_GATE4_CUTOVER_ROLE_KEYS: Final[tuple[str, ...]] = ("gate4_policy_owner", "gate4_verifier", "cutover_authorizer", "cutover_executor")
# All 16 S15 roles, pinned pairwise distinct together: gate4_verifier is independent of the readiness builder /
# validator / attestor (M11) and cutover_authorizer differs from readiness_authorizer (B6).
S15_ALL_ROLE_KEYS: Final[tuple[str, ...]] = (*S15_MANIFEST_ROLE_KEYS, *S15_GATE4_CUTOVER_ROLE_KEYS)
_CUTOVER_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (
    ("authorization", "cutover_authorizer"), ("reservation", "reservation_service"), ("execution", "cutover_executor"),
    ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"),
)
_G4: Final[str] = "gate4_verification_record"
_RESULT: Final[str] = "cutover_execution_result"
_SLOT: Final[str] = "cutover_effect_proof"
_ACTION: Final[str] = "cutover_execution"
_CUTOVER_PREDECESSOR_TYPES: Final[tuple[str, ...]] = (
    "smart_ads/migration_manifest/v1", "smart_ads/manifest_validation_record/v1", "smart_ads/readiness_attestation/v1",
    EffectProof.SCHEMA, Gate4VerificationRecord.SCHEMA, LegacySeamRelease.SCHEMA,
)
_RECORD_TARGET_PARITY: Final[tuple[str, ...]] = (
    "migration_run_context_locator", "manifest_locator", "manifest_digest", "manifest_validation_record_locator",
    "readiness_attestation_locator", "readiness_attestation_effect_proof_locator", "legacy_seam_release_locator",
    "live_certification_head_locator", "live_certification_head_epoch", "live_certification_head_digest",
    "certified_fingerprint_digest", "live_certification_certificate_locator",
)
_RECORD_RESULT_PARITY: Final[tuple[str, ...]] = (
    "migration_run_context_locator", "live_certification_head_locator", "live_certification_head_epoch",
    "live_certification_head_digest", "certified_fingerprint_digest",
)
_GATE4_ARGS: Final[frozenset[str]] = frozenset(
    "gate4_record_locator replay expected_gate4_verifier_identity expected_validator_identity clock previous_clock"
    " resolved_live_certification".split())
_CONTEXT_ARGS: Final[tuple[str, ...]] = (
    "store", "signature_verifier", "require_signed", "role_key_ids", "rollback_role_key_ids", "shadow_operator_key_ids",
    "shadow_effect_key_ids", "allow_unpinned", "expected_clock_key_id", "parquet_codec", "cert_7b_role_key_ids",
)


@dataclass(frozen=True, slots=True)
class ExpectedGate4VerifierIdentity:
    """Pinned Gate-4 verifier build / profile identity (M4)."""
    verifier_build_digest: str
    verifier_profile_digest: str

    def __post_init__(self) -> None:
        for name in ("verifier_build_digest", "verifier_profile_digest"):
            validate_sha256_prefixed(getattr(self, name), field_name=f"expected_gate4_verifier_identity.{name}")


@dataclass(frozen=True, slots=True)
class VerifiedGate4Record:
    """Non-authorizing `gate4_verification_record/v1` bound to a re-verified attestation and live certification.

    ``clock_lower_us`` / ``clock_upper_us`` are the authenticated Gate-4 clock bounds.
    """
    record: Gate4VerificationRecord
    record_locator: ArtifactLocator
    freshness_profile: Gate4FreshnessProfile
    attestation: VerifiedReadinessAttestation
    cert_valid_until_us: int
    non_authorizing: Literal[True]
    clock_lower_us: int
    clock_upper_us: int
    role_keys_pinned: bool
    live_cert: VerifiedLiveCertBundle
    verified_at_us: int
    valid_until_us: int

    def __post_init__(self) -> None:
        if self.non_authorizing is not True:
            raise ClosedValidationError("VerifiedGate4Record.non_authorizing: must be True")


@dataclass(frozen=True, slots=True)
class VerifiedCutoverExecution:
    """`cutover_execution_result/v1` with its effect chain, Gate-4 record and both M8 boundary clocks.

    ``clock_lower_us`` / ``clock_upper_us`` are the authenticated pre-I/O clock bounds.
    """
    result: CutoverExecutionResult
    result_locator: ArtifactLocator
    effect_proof_locator: ArtifactLocator
    gate4: VerifiedGate4Record
    deployment_readback: ConsumerDeploymentReadback
    reservation_clock: ClockAttestation
    pre_io_clock: ClockAttestation
    clock_lower_us: int
    clock_upper_us: int
    role_keys_pinned: bool


def _context(kw: Mapping[str, Any]) -> S15CheckContext:
    return make_s15_check_context(required_roles=S15_ALL_ROLE_KEYS, **{name: kw[name] for name in _CONTEXT_ARGS})


def _same(observed: object, expected: object, *, field_name: str) -> None:
    if type(expected) is ArtifactLocator:
        same_locator(_typed_locator(observed, field_name=field_name), expected, field_name=field_name)
    else:
        require_equal(observed, expected, field_name=field_name)


def _key_id(record: object) -> str | None:
    integrity = getattr(record, "integrity", None)
    if isinstance(record, Mapping) and record.get("integrity") is not None:
        integrity = P1Integrity.from_dict(record["integrity"], require_signed=False)
    return integrity.key_id if integrity is not None and integrity.is_signed else None


def _require_independent(key_id: str | None, others: tuple[tuple[str, object], ...], *, label: str) -> None:
    """Signer independence enforced on the records themselves, even when role pins are absent (M11/B6)."""
    for name, other in others:
        if key_id is not None and key_id == _key_id(other):
            raise ClosedValidationError(f"{label}.integrity.key_id: must be independent of the {name} signer")


def _bound(ctx: S15CheckContext, locator: object, timestamp: object, profile: Gate4FreshnessProfile, *, label: str) -> BoundClock:
    bound = authenticate_bound_clock(ctx, locator, timestamp, label=label)  # type: ignore[arg-type]
    if bound.uncertainty_ms > min(profile.maximum_clock_uncertainty_ms, GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS):
        raise ClosedValidationError(f"{label}.clock_attestation: uncertainty exceeds the Gate-4 maximum_clock_uncertainty_ms")
    return bound


def _load_record(ctx: S15CheckContext, locator: object, expected: object) -> tuple[Gate4VerificationRecord, ArtifactLocator, Gate4FreshnessProfile]:
    if ctx.require_signed and not ctx.allow_unpinned and expected is None:
        raise ClosedValidationError("expected_gate4_verifier_identity: required when require_signed=True and allow_unpinned=False")
    if expected is not None and type(expected) is not ExpectedGate4VerifierIdentity:
        raise ClosedValidationError("expected_gate4_verifier_identity: expected ExpectedGate4VerifierIdentity")
    loc = _typed_locator(locator, field_name=f"{_G4}_locator", expected_type=Gate4VerificationRecord.SCHEMA)
    record = ctx.model(loc, Gate4VerificationRecord, label=_G4)
    same_locator(record.locator(), loc, field_name=f"{_G4}.locator")
    ctx.require_signer(record, "gate4_verifier", label=_G4)
    require_equal(record.verification_status, "PASS", field_name=f"{_G4}.verification_status")
    profile = ctx.model(record.gate4_freshness_profile_locator, Gate4FreshnessProfile, label="gate4_freshness_profile")
    ctx.require_signer(profile, "gate4_policy_owner", label="gate4_freshness_profile")
    if expected is not None:
        for name in ("verifier_build_digest", "verifier_profile_digest"):
            require_equal(getattr(record, name), getattr(expected, name), field_name=f"{_G4}.{name}")
    return record, loc, profile


def _check_record_bindings(record: Gate4VerificationRecord, att: VerifiedReadinessAttestation) -> None:
    """Every record member equals the independently re-verified attestation / validation / manifest chain."""
    vm = att.manifest
    for name, expected in (
        ("migration_run_context_locator", vm.run_context_locator), ("manifest_locator", vm.manifest_locator),
        ("manifest_digest", vm.manifest_identity_digest), ("manifest_validation_record_locator", att.validation.record_locator),
        ("manifest_validation_record_digest", att.validation.record_locator.content_digest),
        ("readiness_attestation_payload_locator", att.payload_locator), ("readiness_attestation_locator", att.attestation_locator),
        ("readiness_attestation_effect_proof_locator", att.effect_proof_locator),
        ("resolved_graph_digest", vm.resolved_graph_digest), ("tripartite_equality_digest", vm.tripartite_equality_digest),
        ("effect_proof_set_digest", vm.effect_proof_set_digest),
    ):
        _same(getattr(record, name), expected, field_name=f"{_G4}.{name}")
    _require_independent(_key_id(record), (("readiness_builder", vm.manifest), ("readiness_validator", att.validation.record),
                                           ("readiness_validator", att.payload), ("readiness_attestor", att.attestation)), label=_G4)


def _reverify_head(ctx: S15CheckContext, gate4: Gate4VerificationRecord, att: VerifiedReadinessAttestation,
                   observed: tuple[object, object], resolved: object, *, label: str) -> VerifiedLiveCertBundle:
    """Re-resolve a head / certificate pair; byte-identical to the Gate-4 record and the manifest's live chain."""
    head, cert = observed
    same_locator(_typed_locator(head, field_name=f"{label}.head"), gate4.live_certification_head_locator, field_name=f"{label}.head")
    same_locator(_typed_locator(cert, field_name=f"{label}.certificate"), gate4.live_certification_certificate_locator,
                 field_name=f"{label}.certificate")
    vm = att.manifest
    slot = vm.manifest.slot_locator
    live = verify_live_certification_head_chain(
        ctx, head, expected_run=vm.run_context_locator, expected_transition_loc=vm.live_cert.transition_locator,
        expected_certificate_loc=cert, expected_selection_loc=slot("gate3_selection"), expected_7b_loc=slot("certification_7b"),  # type: ignore[arg-type]
        expected_fingerprint=gate4.certified_fingerprint_digest, resolved_state=resolved,  # type: ignore[arg-type]
        expected_effect_proof_locs=(slot("candidate_live_call_7b_effect_proof"), slot("reference_live_call_7b_effect_proof")))
    if live.head_bytes != vm.live_cert.head_bytes:
        raise ClosedValidationError(f"{label}.head: not byte-identical to the manifest's live certification head")
    return live


def _check_live_continuity(ctx: S15CheckContext, record: Gate4VerificationRecord, att: VerifiedReadinessAttestation,
                           resolved: object) -> tuple[VerifiedLiveCertBundle, str]:
    pair = (record.live_certification_head_locator, record.live_certification_certificate_locator)
    live = _reverify_head(ctx, record, att, pair, resolved, label=f"{_G4}.live_certification")
    validation, manifest_live = att.validation.record, att.manifest.live_cert
    for name, observed, expected in (
        ("live_certification_head_locator", record.live_certification_head_locator, manifest_live.head_locator),
        ("live_certification_head_locator (validation)", validation.observed_live_certification_head_locator, live.head_locator),
        ("live_certification_certificate_locator", record.live_certification_certificate_locator, manifest_live.certificate_locator),
        ("live_certification_head_epoch", record.live_certification_head_epoch, live.head_epoch),
        ("live_certification_head_epoch (validation)", validation.observed_live_certification_head_epoch, live.head_epoch),
        ("live_certification_head_digest", record.live_certification_head_digest, live.head_digest),
        ("live_certification_head_digest (validation)", validation.observed_live_certification_head_digest, live.head_digest),
        ("certified_fingerprint_digest", record.certified_fingerprint_digest, manifest_live.certified_fingerprint_digest),
    ):
        _same(observed, expected, field_name=f"{_G4}.{name}")
    cert = ctx.load_dict(record.live_certification_certificate_locator, LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, None,
                         label="live_certification_certificate")
    release = ctx.model(record.legacy_seam_release_locator, LegacySeamRelease, label="legacy_seam_release")
    same_locator(record.legacy_seam_release_locator, att.manifest.manifest.tripartite_target.legacy_side.legacy_seam_release_locator,
                 field_name=f"{_G4}.legacy_seam_release_locator")
    same_locator(release.migration_run_context_locator, att.manifest.run_context_locator,
                 field_name="legacy_seam_release.migration_run_context_locator")
    return live, cert["valid_until_utc"]


def _check_window(record: Gate4VerificationRecord, profile: Gate4FreshnessProfile, bound: BoundClock,
                  att: VerifiedReadinessAttestation, cert: tuple[int, str]) -> int:
    """Whole Gate-4 clock interval inside the profile window (m1), attestation-before-Gate-4, M7 cover, exact ``valid_until``."""
    issued = _ts_us(profile.issued_at_utc, field_name="gate4_freshness_profile.issued_at_utc")
    until = _ts_us(profile.valid_until_utc, field_name="gate4_freshness_profile.valid_until_utc")
    if bound.lower_us < issued or bound.upper_us > until:
        raise ClosedValidationError(f"{_G4}.verified_at_utc: outside the gate4_freshness_profile validity window")
    if _ts_us(att.effect_proof["verified_at_utc"], field_name="readiness_attestation_effect_proof.verified_at_utc") > bound.timestamp_us:
        raise ClosedValidationError(f"{_G4}.verified_at_utc: precedes readiness_attestation_effect_proof.verified_at_utc")
    if bound.upper_us >= cert[0]:
        raise ClosedValidationError(f"{_G4}.clock_attestation: upper bound not before certificate.valid_until_utc (M7)")
    require_equal(record.valid_until_utc, compute_gate4_valid_until_utc(record.verified_at_utc, cert[1]), field_name=f"{_G4}.valid_until_utc")
    return _ts_us(record.valid_until_utc, field_name=f"{_G4}.valid_until_utc")


def _check_resolved_inputs(record: Gate4VerificationRecord, att: VerifiedReadinessAttestation, live: VerifiedLiveCertBundle) -> None:
    vm = att.manifest
    expected = sort_artifact_locators((
        vm.run_context_locator, vm.manifest_locator, att.validation.record_locator, att.payload_locator, att.attestation_locator,
        att.effect_proof_locator, live.head_locator, live.certificate_locator, record.legacy_seam_release_locator,
        record.gate4_freshness_profile_locator), field_name=f"{_G4}.expected_resolved_input_locator_set")
    if [canonicalize_jcs(loc.to_dict()) for loc in record.resolved_input_locator_set] != [canonicalize_jcs(loc.to_dict()) for loc in expected]:
        raise ClosedValidationError(f"{_G4}.resolved_input_locator_set: must be the sorted exact 10 verified input locators")


def _gate4_core(ctx: S15CheckContext, kw: Mapping[str, Any]) -> VerifiedGate4Record:
    require_resolved_live_certification(ctx, kw["resolved_live_certification"])
    bounds = outer_clock_bounds(ctx, kw["clock"], kw["previous_clock"])
    record, loc, profile = _load_record(ctx, kw["gate4_record_locator"], kw["expected_gate4_verifier_identity"])
    bound = _bound(ctx, record.clock_attestation_locator, record.verified_at_utc, profile, label=_G4)
    if bounds is not None and bound.timestamp_us > bounds[1]:
        raise ClosedValidationError(f"{_G4}.verified_at_utc: later than the caller clock upper bound")
    att = verify_readiness_attestation_in_context(
        ctx, effect_proof_locator=record.readiness_attestation_effect_proof_locator,
        attestation_locator=record.readiness_attestation_locator, replay=kw["replay"],
        expected_validator_identity=kw["expected_validator_identity"], clock=bound.clock, previous_clock=None,
        resolved_live_certification=kw["resolved_live_certification"])
    _check_record_bindings(record, att)
    live, cert_until = _check_live_continuity(ctx, record, att, kw["resolved_live_certification"])
    valid_until_us = _check_window(record, profile, bound, att, (live.certificate_valid_until_us, cert_until))
    _check_resolved_inputs(record, att, live)
    return VerifiedGate4Record(record, loc, profile, att, live.certificate_valid_until_us, True, bound.lower_us, bound.upper_us,
                               ctx.role_key_ids is not None, live, bound.timestamp_us, valid_until_us)


def verify_gate4_verification_record(
    *, store: CellObjectStorePort, gate4_record_locator: ArtifactLocator, replay: ManifestReplayInputs,
    expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity | None = None,
    expected_validator_identity: ExpectedValidatorIdentity | None = None, clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None, role_key_ids: Mapping[str, str] | None = None,
    rollback_role_key_ids: Mapping[str, str] | None = None, shadow_operator_key_ids: Mapping[str, str] | None = None,
    shadow_effect_key_ids: Mapping[str, str] | None = None, signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True, allow_unpinned: bool = False, expected_clock_key_id: str | None = None,
    resolved_live_certification: ResolvedLiveCertificationState | None = None, parquet_codec: ParquetLandingCodecPort | None = None,
    cert_7b_role_key_ids: Mapping[str, str] | None = None,
) -> VerifiedGate4Record:
    """Verify a non-authorizing `gate4_verification_record/v1` (M4/M7/M11) over its re-verified attestation chain.

    ``role_key_ids`` pins exactly the 16 `S15_ALL_ROLE_KEYS` pairwise distinct; ``cert_7b_role_key_ids`` the 3 7B roles.
    """
    kw = dict(locals())
    return _gate4_core(_context(kw), {name: kw[name] for name in _GATE4_ARGS})


def _verify_cutover_effect(ctx: S15CheckContext, proof_loc: ArtifactLocator, result: CutoverExecutionResult,
                           upper: int | None) -> tuple[dict[str, Any], dict[str, Any], CutoverTarget]:
    keys = None if ctx.role_key_ids is None else MappingProxyType({slot: ctx.role_key_ids[role] for slot, role in _CUTOVER_EFFECT_ROLES})
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=proof_loc, expected_action=_ACTION, expected_dag_slot=_SLOT,
        expected_result_schema=CutoverExecutionResult.SCHEMA, expected_result_locator=result.locator(),
        subject_validator=lambda subj: validate_cutover_target_subject(subj, result), signature_verifier=ctx.verifier,
        require_signed=ctx.require_signed, expected_key_ids=keys, required_predecessor_types=_CUTOVER_PREDECESSOR_TYPES,
        allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=upper)
    target = validate_cutover_target_subject(require_mapping(auth["subject"], label=f"{_SLOT}.authorization.subject"), result)
    return proof, auth, target


def _check_authorization(ctx: S15CheckContext, proof: Mapping[str, Any], auth: Mapping[str, Any], gate4: VerifiedGate4Record,
                         reservation: Mapping[str, Any]) -> None:
    """M10 exact predecessors, B6 distinct human authorization and gate4.verified <= issued <= reserved (M9)."""
    att, rec = gate4.attestation, gate4.record
    require_exact_predecessors(auth, (att.manifest.manifest_locator, att.validation.record_locator, att.attestation_locator,
                                      att.effect_proof_locator, gate4.record_locator, rec.legacy_seam_release_locator),
                               label=f"{_SLOT}.authorization")
    auth_loc = _typed_locator(ArtifactLocator.from_dict(proof["authorization_locator"]), field_name=f"{_SLOT}.authorization_locator",
                              expected_type=AuthorizationReceipt.SCHEMA)
    if canonicalize_jcs(auth_loc.to_dict()) == canonicalize_jcs(att.authorization_locator.to_dict()):
        raise ClosedValidationError(f"{_SLOT}.authorization_locator: reuses the readiness attestation authorization")
    if auth["single_use_nonce"] == att.authorization_nonce:
        raise ClosedValidationError(f"{_SLOT}.authorization.single_use_nonce: reuses the readiness attestation nonce")
    att_auth = chain_record(ctx, att.effect_proof, "authorization_locator", AuthorizationReceipt, label="readiness_attestation_effect_proof")
    _require_independent(_key_id(auth), (("readiness_authorizer", att_auth),), label=f"{_SLOT}.authorization")
    issued = _ts_us(auth["issued_at_utc"], field_name=f"{_SLOT}.authorization.issued_at_utc")
    reserved = _ts_us(reservation["reserved_at_utc"], field_name=f"{_SLOT}.reservation.reserved_at_utc")
    if not gate4.verified_at_us <= issued <= reserved:
        raise ClosedValidationError(f"{_SLOT}: gate4.verified_at_utc <= authorization.issued_at_utc <= reserved_at_utc violated (M9)")


def _check_parity(target: CutoverTarget, result: CutoverExecutionResult, gate4: VerifiedGate4Record) -> None:
    """M10: explicit `CutoverTarget` <-> `Gate4VerificationRecord` <-> `CutoverExecutionResult` field parity."""
    rec = gate4.record
    for name in _RECORD_TARGET_PARITY:
        _same(getattr(target, name), getattr(rec, name), field_name=f"cutover_target.{name}")
    for name in _RECORD_RESULT_PARITY:
        _same(getattr(result, name), getattr(rec, name), field_name=f"{_RESULT}.{name}")
    for doc, label in ((target, "cutover_target"), (result, _RESULT)):
        _same(doc.gate4_verification_record_locator, gate4.record_locator, field_name=f"{label}.gate4_verification_record_locator")
        _same(doc.tripartite_cutover_digest, rec.tripartite_equality_digest, field_name=f"{label}.tripartite_cutover_digest")
    require_equal(target.gate4_valid_until_utc, rec.valid_until_utc, field_name="cutover_target.gate4_valid_until_utc")
    cert_until = _ts_us(target.live_certification_certificate_valid_until_utc,
                        field_name="cutover_target.live_certification_certificate_valid_until_utc")
    require_equal(cert_until, gate4.cert_valid_until_us, field_name="cutover_target.live_certification_certificate_valid_until_utc")


def _fresh_readback(ctx: S15CheckContext, target: CutoverTarget, result: CutoverExecutionResult, gate4: VerifiedGate4Record,
                    replay: ManifestReplayInputs) -> ConsumerDeploymentReadback:
    """M6/M-2: fresh pre-I/O readback pinned to the shadow activation, tripartite consumer side and slot-8 deployment result."""
    rb = verify_consumer_deployment_readback(
        target.consumer_deployment_readback_locator, max_clock_uncertainty_ms=GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS,
        max_capture_age_seconds=GATE4_MAXIMUM_AGE_SECONDS, conductor_raw_bytes=replay.conductor_raw_bytes,
        routing_analyzer=replay.routing_analyzer, store=ctx.store, evaluation_clock_attestation=result.pre_io_clock_attestation_locator,
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    rb_loc = rb.locator()
    for doc, label in ((target, "cutover_target"), (result, _RESULT)):
        _same(doc.consumer_deployment_readback_locator, rb_loc, field_name=f"{label}.consumer_deployment_readback_locator")
        _same(doc.consumer_deployment_readback_digest, rb_loc.content_digest, field_name=f"{label}.consumer_deployment_readback_digest")
    vm = gate4.attestation.manifest
    act = ctx.model(vm.shadow_acceptance.record.shadow_mode_activation_result_locator, ShadowModeActivationResult, label="shadow_mode_activation")
    consumer = vm.manifest.tripartite_target.consumer_side
    for name, observed, expected in (
        ("migration_run_context_locator", rb.migration_run_context_locator, target.migration_run_context_locator),
        ("consumer_repository", (rb.consumer_repository, act.consumer_repository, consumer.repository), target.consumer_repository),
        ("consumer_commit_sha", (rb.consumer_commit_sha, act.consumer_commit_sha, consumer.commit_sha), target.consumer_commit_sha),
        ("consumer_feature_flag_contract_locator", (rb.feature_flag_contract_locator, act.consumer_feature_flag_contract_locator,
                                                    consumer.feature_flag_contract_locator), target.consumer_feature_flag_contract_locator),
        ("ibvi_ads_delegation_contract_locator", (rb.ibvi_ads_delegation_contract_locator, consumer.ibvi_ads_delegation_contract_locator),
         target.ibvi_ads_delegation_contract_locator),
        ("flag_key", (rb.live_flag_key, act.flag_key), target.flag_key),
        ("routing_target", (rb.live_enabled_smart_ads_route, act.routing_target), target.routing_target),
        ("tenant_ref", (act.tenant_ref,), target.tenant_ref), ("binding_ref", (act.binding_ref,), target.binding_ref),
    ):
        for value in observed if type(observed) is tuple else (observed,):
            _same(value, expected, field_name=f"cutover_target.{name} (fresh readback / shadow activation / tripartite)")
    for name in ("deployment_config_result_locator", "deployed_release_id", "runtime_binary_sha256"):
        _same(getattr(rb, name), getattr(vm, name), field_name=f"consumer_deployment_readback.{name} (slot-8 deployment_config_execution_result)")
    return rb


def _check_deadlines(upper_us: int, gate4: VerifiedGate4Record, *, label: str) -> None:
    if upper_us > gate4.valid_until_us:
        raise ClosedValidationError(f"{label}: clock upper bound exceeds gate4_verification_record.valid_until_utc (expired Gate-4)")
    if upper_us >= gate4.cert_valid_until_us:
        raise ClosedValidationError(f"{label}: clock upper bound not before live_certification_certificate.valid_until_utc")


def _check_boundaries(ctx: S15CheckContext, result: CutoverExecutionResult, gate4: VerifiedGate4Record,
                      records: tuple[Mapping[str, Any], Mapping[str, Any]], resolved: object) -> tuple[BoundClock, BoundClock]:
    """M8 two-boundary freshness: reservation and pre-I/O clocks, deadlines and head / certificate continuity."""
    reservation, execution = records
    profile, rec, att = gate4.freshness_profile, gate4.record, gate4.attestation
    res_lbl, pre_lbl = f"{_RESULT}.reservation_boundary", f"{_RESULT}.pre_io_boundary"
    res = _bound(ctx, result.reservation_clock_attestation_locator, reservation["reserved_at_utc"], profile, label=res_lbl)
    _reverify_head(ctx, rec, att, (result.reservation_observed_head_locator, result.reservation_observed_certificate_locator),
                   resolved, label=res_lbl)
    _check_deadlines(res.upper_us, gate4, label=res_lbl)
    if canonicalize_jcs(result.reservation_clock_attestation_locator.to_dict()) == canonicalize_jcs(result.pre_io_clock_attestation_locator.to_dict()):
        raise ClosedValidationError(f"{pre_lbl}: pre-I/O clock must differ from the reservation clock")
    pre = _bound(ctx, result.pre_io_clock_attestation_locator, result.effective_cutover_at_utc, profile, label=pre_lbl)
    verify_clock_monotonicity(res.clock, pre.clock)
    if pre.upper_us - res.lower_us > profile.maximum_cutover_dispatch_deadline_seconds * 1_000_000:
        raise ClosedValidationError(f"{pre_lbl}: exceeds maximum_cutover_dispatch_deadline_seconds after the reservation boundary")
    if pre.upper_us > _ts_us(profile.valid_until_utc, field_name="gate4_freshness_profile.valid_until_utc"):
        raise ClosedValidationError(f"{pre_lbl}: clock upper bound exceeds gate4_freshness_profile.valid_until_utc")
    _check_deadlines(pre.upper_us, gate4, label=pre_lbl)
    _reverify_head(ctx, rec, att, (result.pre_io_observed_head_locator, result.pre_io_observed_certificate_locator), resolved, label=pre_lbl)
    if pre.timestamp_us > _ts_us(execution["executed_at_utc"], field_name=f"{_SLOT}.execution.executed_at_utc"):
        raise ClosedValidationError(f"{_RESULT}.effective_cutover_at_utc: later than execution.executed_at_utc")
    return res, pre


def _cutover_core(ctx: S15CheckContext, kw: Mapping[str, Any]) -> VerifiedCutoverExecution:
    require_resolved_live_certification(ctx, kw["resolved_live_certification"])
    bounds = outer_clock_bounds(ctx, kw["clock"], kw["previous_clock"])
    result_loc = _typed_locator(kw["cutover_result_locator"], field_name=f"{_RESULT}_locator", expected_type=CutoverExecutionResult.SCHEMA)
    result = ctx.model(result_loc, CutoverExecutionResult, label=_RESULT)
    same_locator(result.locator(), result_loc, field_name=f"{_RESULT}.locator")
    ctx.require_signer(result, "cutover_executor", label=_RESULT)
    proof_loc = _typed_locator(kw["effect_proof_locator"], field_name=f"{_SLOT}_locator", expected_type=EffectProof.SCHEMA)
    proof, auth, target = _verify_cutover_effect(ctx, proof_loc, result, None if bounds is None else bounds[1])
    gate4 = _gate4_core(ctx, {**{name: kw[name] for name in _GATE4_ARGS - {"gate4_record_locator"}},
                              "gate4_record_locator": target.gate4_verification_record_locator})
    reservation = chain_record(ctx, proof, "reservation_locator", AuthorizationReservationRecord, label=_SLOT)
    execution = chain_record(ctx, proof, "execution_locator", ExecutionReceipt, label=_SLOT)
    _check_authorization(ctx, proof, auth, gate4, reservation)
    _check_parity(target, result, gate4)
    res, pre = _check_boundaries(ctx, result, gate4, (reservation, execution), kw["resolved_live_certification"])
    readback = _fresh_readback(ctx, target, result, gate4, kw["replay"])
    return VerifiedCutoverExecution(result, result_loc, proof_loc, gate4, readback, res.clock, pre.clock, pre.lower_us, pre.upper_us,
                                    ctx.role_key_ids is not None)


def verify_cutover_execution_result(
    *, store: CellObjectStorePort, effect_proof_locator: ArtifactLocator, cutover_result_locator: ArtifactLocator,
    replay: ManifestReplayInputs, expected_gate4_verifier_identity: ExpectedGate4VerifierIdentity | None = None,
    expected_validator_identity: ExpectedValidatorIdentity | None = None, clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None, role_key_ids: Mapping[str, str] | None = None,
    rollback_role_key_ids: Mapping[str, str] | None = None, shadow_operator_key_ids: Mapping[str, str] | None = None,
    shadow_effect_key_ids: Mapping[str, str] | None = None, signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True, allow_unpinned: bool = False, expected_clock_key_id: str | None = None,
    resolved_live_certification: ResolvedLiveCertificationState | None = None, parquet_codec: ParquetLandingCodecPort | None = None,
    cert_7b_role_key_ids: Mapping[str, str] | None = None,
) -> VerifiedCutoverExecution:
    """Verify a `cutover_execution_result/v1` and its `cutover_execution` effect chain (M6/M8/M9/M10, B6).

    ``replay`` also supplies the conductor bytes and routing analyzer of the fresh pre-I/O consumer readback.
    """
    kw = dict(locals())
    core = {name: kw[name] for name in (_GATE4_ARGS - {"gate4_record_locator"}) | {"effect_proof_locator", "cutover_result_locator"}}
    return _cutover_core(_context(kw), core)


__all__ = [
    "ExpectedGate4VerifierIdentity", "S15_ALL_ROLE_KEYS", "S15_GATE4_CUTOVER_ROLE_KEYS", "VerifiedCutoverExecution",
    "VerifiedGate4Record", "verify_cutover_execution_result", "verify_gate4_verification_record",
]
