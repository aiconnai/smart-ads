"""Store-backed readiness-attestation and Gate-4/S16 readiness-chain verifiers (ADR-0001 §§12.3, 12.6; Spec v3 §3.4)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Final

from smart_ads.application.consumer_verification import check_s16_readback_parity, verify_s16_cutover_readback, verify_s16_readback_evidence
from smart_ads.application.gate3_verification import authenticate_clock_attestation, verify_clock_monotonicity, verify_gate3_selection_chain
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _ts_us, verify_git_commit_parent_chain, verify_stored_canonical_build_chain, verify_stored_decomposition_tip, verify_stored_legacy_merge_evidence, verify_stored_migration_run_context
from smart_ads.application.readiness_manifest_slots import S15_MANIFEST_ROLE_KEYS, S15CheckContext, dict_locator, make_s15_check_context, require_exact_predecessors, verify_delivery_mode_decision, verify_slot_deployment_config, verify_slot_gate3_selection, verify_slot_workload_identity, verify_slots_7b_pair
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity, ManifestReplayInputs, VerifiedManifestValidation, VerifiedMigrationManifest, _7b_tolerance_profiles, _load_7b_evidence, _native_projector_from_evidence, check_validator_identity, compute_manifest_derived_digests, require_resolved_live_certification, verify_manifest_validation_record
from smart_ads.application.reconciliation_and_fork_verification import verify_live_read_activation_receipt
from smart_ads.application.rollback_drill_checks import BoundClock, authenticate_bound_clock, require_equal, same_locator
from smart_ads.application.rollback_verification import verify_rollback_test_receipt
from smart_ads.application.shadow_proof_verification import verify_shadow_acceptance_record
from smart_ads.contracts.consumer import ConsumerDeploymentReadback
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, _typed_locator, sort_artifact_locators
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.gate4_cutover import Gate4VerificationRecord
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.operational_evidence import OperationalReadEvidence
from smart_ads.contracts.pre_cutover_effects import DEPLOYMENT_RESULT_VERIFIED_STATUS, DeploymentConfigExecutionResult, DeploymentTarget, validate_deployment_subject
from smart_ads.contracts.readiness_attestation import ReadinessAttestation, ReadinessAttestationPayload, ReadinessAttestationTarget, validate_readiness_attestation_subject
from smart_ads.contracts.readiness_manifest import ManifestValidationRecord, MigrationManifest
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping
from smart_ads.contracts.schemas import AdmittedCollection, CollectionResult
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, OperationalReadProofSet
from smart_ads.domain.registry import PrivateRegistrySnapshot
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort
from smart_ads.reconciliation.bundle_record import Certification7BRecord

_ACTION: Final[str] = "readiness_attestation_sign"
_SLOT: Final[str] = "readiness_attestation_effect_proof"
_ATT: Final[str] = "readiness_attestation"
_PAYLOAD: Final[str] = "readiness_attestation_payload"
_TARGET: Final[str] = "readiness_attestation_target"
_PAYLOAD_STATUS: Final[str] = "ready_for_attestation"
_PREDECESSOR_TYPES: Final[tuple[str, ...]] = (
    ReadinessAttestationPayload.SCHEMA, "smart_ads/migration_manifest/v1", "smart_ads/manifest_validation_record/v1",
)
# Keyword inputs of `verify_readiness_attestation_in_context` beyond the context itself.
_CORE_ARGS: Final[frozenset[str]] = frozenset(
    "effect_proof_locator attestation_locator replay expected_validator_identity clock previous_clock"
    " resolved_live_certification".split())
# Digest members shared by the payload and the effect subject, compared against the verified manifest.
_DIGEST_MEMBERS: Final[tuple[tuple[str, str], ...]] = (
    ("resolved_graph_digest", "resolved_graph_digest"), ("tripartite_equality_digest", "tripartite_equality_digest"),
    ("effect_proof_set_digest", "effect_proof_set_digest"), ("manifest_digest", "manifest_identity_digest"),
)
_READINESS_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (
    ("authorization", "readiness_authorizer"), ("reservation", "reservation_service"),
    ("execution", "readiness_attestation_executor"), ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"),
)
_DEPLOYMENT_EFFECT_ROLES: Final[tuple[tuple[str, str], ...]] = (
    ("authorization", "readiness_authorizer"), ("reservation", "reservation_service"),
    ("execution", "deployment_verifier"), ("consumption", "consumption_ledger"), ("effect_proof", "readiness_builder"),
)


@dataclass(frozen=True, slots=True)
class VerifiedReadinessAttestation:
    """`readiness_attestation/v1` bound to its payload, effect chain and re-verified manifest validation.

    ``clock_lower_us`` / ``clock_upper_us`` are the authenticated caller-clock bounds (``None`` without a clock).
    """
    attestation: ReadinessAttestation; attestation_locator: ArtifactLocator; payload: ReadinessAttestationPayload
    payload_locator: ArtifactLocator; effect_proof: Mapping[str, Any]; effect_proof_locator: ArtifactLocator
    authorization_locator: ArtifactLocator; authorization_nonce: str; validation: VerifiedManifestValidation
    manifest: VerifiedMigrationManifest; clock_lower_us: int | None; clock_upper_us: int | None; role_keys_pinned: bool


def outer_clock_bounds(ctx: S15CheckContext, clock: object, previous_clock: object) -> tuple[int, int] | None:
    """Authenticate the optional caller clock (+ monotonic ``previous_clock``); return its ``(lower, upper)``."""
    if clock is None:
        if previous_clock is not None:
            raise ClosedValidationError("previous_clock: requires clock")
        return None
    sig: dict[str, Any] = {"store": ctx.store, "signature_verifier": ctx.verifier, "require_signed": ctx.require_signed}
    current = authenticate_clock_attestation(clock, field_name="clock", **sig)
    if ctx.clock_key_id is not None and (current.integrity is None or current.integrity.key_id != ctx.clock_key_id):
        raise ClosedValidationError("clock.integrity.key_id: does not match expected_clock_key_id")
    if previous_clock is not None:
        prev = authenticate_clock_attestation(previous_clock, field_name="previous_clock", **sig)
        if ctx.clock_key_id is not None and (prev.integrity is None or prev.integrity.key_id != ctx.clock_key_id):
            raise ClosedValidationError("previous_clock.integrity.key_id: does not match expected_clock_key_id")
        verify_clock_monotonicity(prev, current)
    return current.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)


def manifest_role_subset(roles: Mapping[str, str] | None) -> Mapping[str, str] | None:
    """The exact 12-role S15 manifest/attestation pin map carved out of a wider (e.g. 16-role) validated map."""
    return None if roles is None else MappingProxyType({role: roles[role] for role in S15_MANIFEST_ROLE_KEYS})


def chain_record(ctx: S15CheckContext, proof: Mapping[str, Any], key: str, cls: type[Any], *, label: str) -> dict[str, Any]:
    """Re-load one already chain-verified record (reservation / execution) of a non-PR4 effect proof."""
    loc = dict_locator(proof, key, cls.SCHEMA, label=label)
    return ctx.load_dict(loc, cls.SCHEMA, cls.CORE_KEYS, label=f"{label}.{key.removesuffix('_locator')}")


def _load_attestation(ctx: S15CheckContext, locator: object) -> tuple[ReadinessAttestation, ArtifactLocator, ReadinessAttestationPayload, ArtifactLocator]:
    att_loc = _typed_locator(locator, field_name=f"{_ATT}_locator", expected_type=ReadinessAttestation.SCHEMA)
    attestation = ctx.model(att_loc, ReadinessAttestation, label=_ATT)
    same_locator(attestation.locator(), att_loc, field_name=f"{_ATT}.locator")
    ctx.require_signer(attestation, "readiness_attestor", label=_ATT)
    require_equal(attestation.decision, "ready", field_name=f"{_ATT}.decision")
    payload = ctx.model(attestation.payload_locator, ReadinessAttestationPayload, label=_PAYLOAD)
    payload_loc = payload.locator()
    same_locator(payload_loc, attestation.payload_locator, field_name=f"{_ATT}.payload_locator")
    ctx.require_signer(payload, "readiness_validator", label=_PAYLOAD)
    require_equal(payload.payload_status, _PAYLOAD_STATUS, field_name=f"{_PAYLOAD}.payload_status")
    return attestation, att_loc, payload, payload_loc

def _verify_effect(ctx: S15CheckContext, proof_loc: ArtifactLocator, attestation: ReadinessAttestation, upper: int | None) -> tuple[dict[str, Any], dict[str, Any], ReadinessAttestationTarget]:
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=proof_loc, expected_action=_ACTION, expected_dag_slot=_SLOT,
        expected_result_schema=ReadinessAttestation.SCHEMA, expected_result_locator=attestation.locator(),
        subject_validator=lambda subj: validate_readiness_attestation_subject(subj, attestation), signature_verifier=ctx.verifier,
        require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys("readiness_attestation_executor"),
        required_predecessor_types=_PREDECESSOR_TYPES, allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=upper)
    return proof, auth, ReadinessAttestationTarget.from_dict(require_mapping(auth["subject"], label=f"{_SLOT}.authorization.subject"))

def _check_bindings(attestation: ReadinessAttestation, payload: ReadinessAttestationPayload, payload_loc: ArtifactLocator, proof: Mapping[str, Any], target: ReadinessAttestationTarget) -> None:
    """M9: the attestation names exactly the proof's authorization / reservation and the subject's payload."""
    for key, schema in (("authorization_locator", AuthorizationReceipt.SCHEMA), ("reservation_locator", AuthorizationReservationRecord.SCHEMA)):
        same_locator(getattr(attestation, key), dict_locator(proof, key, schema, label=_SLOT), field_name=f"{_ATT}.{key}")
    same_locator(target.readiness_attestation_payload_locator, payload_loc, field_name=f"{_TARGET}.readiness_attestation_payload_locator")
    require_equal(target.readiness_attestation_payload_digest, payload_loc.content_digest, field_name=f"{_TARGET}.readiness_attestation_payload_digest")
    require_equal(attestation.payload_digest, payload_loc.content_digest, field_name=f"{_ATT}.payload_digest")

def _check_digest_parity(doc: Any, label: str, validation: VerifiedManifestValidation) -> None:
    """Exact run / manifest / validation / M3 digest parity of the payload or subject with the verified chain."""
    vm = validation.manifest
    same_locator(doc.migration_run_context_locator, vm.run_context_locator, field_name=f"{label}.migration_run_context_locator")
    same_locator(doc.manifest_locator, vm.manifest_locator, field_name=f"{label}.manifest_locator")
    same_locator(doc.manifest_validation_record_locator, validation.record_locator, field_name=f"{label}.manifest_validation_record_locator")
    require_equal(doc.manifest_validation_record_digest, validation.record_locator.content_digest, field_name=f"{label}.manifest_validation_record_digest")
    for member, attr in _DIGEST_MEMBERS:
        require_equal(getattr(doc, member), getattr(vm, attr), field_name=f"{label}.{member}")

def _check_chronology(ctx: S15CheckContext, validation: VerifiedManifestValidation, payload: ReadinessAttestationPayload, attestation: ReadinessAttestation, chain: tuple[Mapping[str, Any], ...], upper: int | None) -> None:
    """M9: validated <= finalized <= auth.issued <= reserved <= attested <= executed (never vs auth.valid_until, m1)."""
    proof, auth = chain
    reservation, execution = chain_record(ctx, proof, "reservation_locator", AuthorizationReservationRecord, label=_SLOT), chain_record(ctx, proof, "execution_locator", ExecutionReceipt, label=_SLOT)
    steps = (
        ("manifest_validation_record.validated_at_utc", validation.validated_at_us),
        (f"{_PAYLOAD}.finalized_at_utc", _ts_us(payload.finalized_at_utc, field_name=f"{_PAYLOAD}.finalized_at_utc")),
        (f"{_SLOT}.authorization.issued_at_utc", _ts_us(auth["issued_at_utc"], field_name=f"{_SLOT}.authorization.issued_at_utc")),
        (f"{_SLOT}.reservation.reserved_at_utc", _ts_us(reservation["reserved_at_utc"], field_name=f"{_SLOT}.reservation.reserved_at_utc")),
        (f"{_ATT}.attested_at_utc", _ts_us(attestation.attested_at_utc, field_name=f"{_ATT}.attested_at_utc")),
        (f"{_SLOT}.execution.executed_at_utc", _ts_us(execution["executed_at_utc"], field_name=f"{_SLOT}.execution.executed_at_utc")),
    )
    for (prev_name, prev_us), (name, us) in zip(steps, steps[1:]):
        if prev_us > us:
            raise ClosedValidationError(f"{name}: precedes {prev_name} (M9 causal chronology)")
    if upper is not None and steps[4][1] > upper:
        raise ClosedValidationError(f"{_ATT}.attested_at_utc: later than the caller clock upper bound")


def _validate(ctx: S15CheckContext, payload: ReadinessAttestationPayload, kw: Mapping[str, Any]) -> VerifiedManifestValidation:
    return verify_manifest_validation_record(
        store=ctx.store, validation_record_locator=payload.manifest_validation_record_locator, replay=kw["replay"],
        expected_validator_identity=kw["expected_validator_identity"], clock=kw["clock"],
        role_key_ids=manifest_role_subset(ctx.role_key_ids), rollback_role_key_ids=ctx.rollback_role_key_ids,
        shadow_operator_key_ids=ctx.shadow_operator_key_ids, shadow_effect_key_ids=ctx.shadow_effect_key_ids,
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, allow_unpinned=ctx.allow_unpinned,
        expected_clock_key_id=ctx.clock_key_id, resolved_live_certification=kw["resolved_live_certification"],
        parquet_codec=ctx.parquet_codec, cert_7b_role_key_ids=ctx.cert_7b_role_key_ids)


def _verify_core(ctx: S15CheckContext, kw: Mapping[str, Any]) -> VerifiedReadinessAttestation:
    bounds = outer_clock_bounds(ctx, kw["clock"], kw["previous_clock"])
    upper = None if bounds is None else bounds[1]
    proof_loc = _typed_locator(kw["effect_proof_locator"], field_name=f"{_SLOT}_locator", expected_type=EffectProof.SCHEMA)
    attestation, att_loc, payload, payload_loc = _load_attestation(ctx, kw["attestation_locator"])
    proof, auth, target = _verify_effect(ctx, proof_loc, attestation, upper)
    validation = _validate(ctx, payload, kw)
    vm = validation.manifest
    require_exact_predecessors(auth, (payload_loc, vm.manifest_locator, validation.record_locator), label=f"{_SLOT}.authorization")
    _check_bindings(attestation, payload, payload_loc, proof, target)
    _check_digest_parity(payload, _PAYLOAD, validation)
    _check_digest_parity(target, _TARGET, validation)
    _check_chronology(ctx, validation, payload, attestation, (proof, auth), upper)
    nonce = auth["single_use_nonce"]
    return VerifiedReadinessAttestation(
        attestation, att_loc, payload, payload_loc, MappingProxyType(proof), proof_loc, attestation.authorization_locator,
        nonce, validation, vm, None if bounds is None else bounds[0], upper, ctx.role_key_ids is not None)


def verify_readiness_attestation(
    *, store: CellObjectStorePort, effect_proof_locator: ArtifactLocator, attestation_locator: ArtifactLocator,
    replay: ManifestReplayInputs, expected_validator_identity: ExpectedValidatorIdentity | None = None,
    clock: ClockAttestation | None = None, previous_clock: ClockAttestation | None = None,
    role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None,
    shadow_operator_key_ids: Mapping[str, str] | None = None, shadow_effect_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None, resolved_live_certification: ResolvedLiveCertificationState | None = None,
    parquet_codec: ParquetLandingCodecPort | None = None, cert_7b_role_key_ids: Mapping[str, str] | None = None,
) -> VerifiedReadinessAttestation:
    """Verify a `readiness_attestation/v1`, its payload and `readiness_attestation_sign` effect chain (M9/M10).

    ``role_key_ids`` pins exactly the 12 `S15_MANIFEST_ROLE_KEYS` and ``cert_7b_role_key_ids`` the 3 `S15_CERT_7B_ROLE_KEYS`;
    the manifest validation record (and so the full manifest) is re-verified independently, never trusted from the payload.
    """
    core = {key: value for key, value in locals().items() if key in _CORE_ARGS}
    ctx = make_s15_check_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed, role_key_ids=role_key_ids,
        rollback_role_key_ids=rollback_role_key_ids, shadow_operator_key_ids=shadow_operator_key_ids,
        shadow_effect_key_ids=shadow_effect_key_ids, allow_unpinned=allow_unpinned,
        expected_clock_key_id=expected_clock_key_id, parquet_codec=parquet_codec, cert_7b_role_key_ids=cert_7b_role_key_ids)
    return verify_readiness_attestation_in_context(ctx, **core)


def verify_readiness_attestation_in_context(ctx: S15CheckContext, **kw: Any) -> VerifiedReadinessAttestation:
    """`verify_readiness_attestation` over an already validated (possibly 16-role Gate-4) `S15CheckContext`."""
    if type(ctx) is not S15CheckContext:
        raise ClosedValidationError("ctx: expected S15CheckContext")
    if set(kw) != _CORE_ARGS:
        raise ClosedValidationError(f"verify_readiness_attestation_in_context: expected exactly {sorted(_CORE_ARGS)!r}")
    require_resolved_live_certification(ctx, kw["resolved_live_certification"])
    if ctx.require_signed and not ctx.allow_unpinned and kw["expected_validator_identity"] is None:
        raise ClosedValidationError("expected_validator_identity: required when require_signed=True and allow_unpinned=False")
    return _verify_core(ctx, kw)


def _s16_key_id(obj: object) -> str | None:
    integ = obj.get("integrity") if isinstance(obj, Mapping) else getattr(obj, "integrity", None)
    if integ is None:
        return None
    parsed = integ if isinstance(integ, P1Integrity) else P1Integrity.from_dict(integ, require_signed=False)
    return parsed.key_id if parsed.is_signed else None


def _check_mvr_and_pay_for_g4(ctx: Any, g4: Gate4VerificationRecord, g4_clk_ts_us: int, man_gen_us: int, cert_until_us: int, *, label: str) -> tuple[ManifestValidationRecord, ReadinessAttestationPayload, ReadinessAttestation, BoundClock]:
    mvr = ctx.model(g4.manifest_validation_record_locator, ManifestValidationRecord, label=f"{label}.manifest_validation_record")
    same_locator(mvr.locator(), g4.manifest_validation_record_locator, field_name=f"{label}.mvr.locator")
    ctx.require_signer(mvr, "readiness_validator", label=f"{label}.manifest_validation_record")
    require_equal(mvr.validation_status, "PASS", field_name=f"{label}.mvr.validation_status")
    for name, g4_name in (("migration_run_context_locator", "migration_run_context_locator"), ("manifest_locator", "manifest_locator"), ("manifest_digest", "manifest_digest"), ("observed_live_certification_head_locator", "live_certification_head_locator"), ("observed_live_certification_head_epoch", "live_certification_head_epoch"), ("observed_live_certification_head_digest", "live_certification_head_digest"), ("resolved_graph_digest", "resolved_graph_digest"), ("tripartite_equality_digest", "tripartite_equality_digest"), ("effect_proof_set_digest", "effect_proof_set_digest")):
        require_equal(getattr(mvr, name), getattr(g4, g4_name), field_name=f"{label}.mvr.{name}")
    mvr_clk = authenticate_bound_clock(ctx, mvr.clock_attestation_locator, mvr.validated_at_utc, label=f"{label}.mvr")
    if not (man_gen_us <= mvr_clk.timestamp_us <= g4_clk_ts_us) or mvr_clk.upper_us >= cert_until_us:
        raise ClosedValidationError(f"{label}.mvr.validated_at_utc: chronology or certificate bound violated")
    pay = ctx.model(g4.readiness_attestation_payload_locator, ReadinessAttestationPayload, label=f"{label}.readiness_payload")
    same_locator(pay.locator(), g4.readiness_attestation_payload_locator, field_name=f"{label}.readiness_payload.locator")
    ctx.require_signer(pay, "readiness_validator", label=f"{label}.readiness_payload")
    require_equal(pay.payload_status, _PAYLOAD_STATUS, field_name=f"{label}.readiness_payload.payload_status")
    for name in ("migration_run_context_locator", "manifest_locator", "manifest_digest", "manifest_validation_record_locator", "resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest"):
        require_equal(getattr(pay, name), getattr(g4, name), field_name=f"{label}.readiness_payload.{name}")
    require_equal(pay.manifest_validation_record_digest, g4.manifest_validation_record_digest, field_name=f"{label}.readiness_payload.mvr_digest")
    att = ctx.model(g4.readiness_attestation_locator, ReadinessAttestation, label=f"{label}.readiness_attestation")
    same_locator(att.locator(), g4.readiness_attestation_locator, field_name=f"{label}.readiness_attestation.locator")
    ctx.require_signer(att, "readiness_attestor", label=f"{label}.readiness_attestation")
    for nm, obs, exp in (("decision", att.decision, "ready"), ("payload_locator", att.payload_locator, g4.readiness_attestation_payload_locator), ("payload_digest", att.payload_digest, g4.readiness_attestation_payload_locator.content_digest)):
        _eq(obs, exp, f"{label}.readiness_attestation.{nm}")
    return mvr, pay, att, mvr_clk


def _s15_ctx_from_s16(ctx: Any) -> S15CheckContext:
    return S15CheckContext(
        ctx.store, ctx.verifier, ctx.require_signed, ctx.allow_unpinned, ctx.role_key_ids, ctx.clock_key_id,
        ctx.rollback_role_key_ids, ctx.shadow_operator_key_ids, ctx.shadow_effect_key_ids, ctx.parquet_codec, ctx.cert_7b_role_key_ids,
    )


def _verify_s16_7b_recomputation(ctx: S15CheckContext, pair: Any, gate3_state: Any, alg_digests: Mapping[str, str] | None) -> None:
    from smart_ads.reconciliation.bundle_common import Bundle7BDefectError
    from smart_ads.reconciliation.bundle_verify import verify_certification_7b_record
    if alg_digests is None and ctx.require_signed and not ctx.allow_unpinned: raise ClosedValidationError("cert_7b_algorithm_digests: required when require_signed=True and allow_unpinned=False")
    rec = pair.record
    ev = _load_7b_evidence(ctx, rec, (pair.cand_result_locator, pair.ref_result_locator))
    profs = _7b_tolerance_profiles(ctx, rec, None)
    try:
        verify_certification_7b_record(
            rec, migration_run_context_locator=rec.migration_run_context_locator, gate3_selection=gate3_state,
            gate3_certification_fingerprint=rec.candidate_execution.gate3_certification_fingerprint, **ev,
            candidate_effect_proof_locator=rec.candidate_execution.effect_proof_locator, candidate_effect_result_locator=pair.cand_result_locator,
            reference_effect_proof_locator=rec.reference_execution.effect_proof_locator, reference_effect_result_locator=pair.ref_result_locator,
            tolerance_profiles=profs, project_native_request=_native_projector_from_evidence(ev, alg_digests), require_signed=ctx.require_signed)
    except Bundle7BDefectError as exc: raise ClosedValidationError(str(exc)) from exc

def _verify_s16_prereq_slots(ctx: Any, g4: Gate4VerificationRecord, manifest: MigrationManifest, release: LegacySeamRelease, man_gen_us: int, *, label: str) -> Mapping[str, Any]:
    slot, run, s15_ctx = manifest.slot_locator, manifest.migration_run_context_locator, _s15_ctx_from_s16(ctx)
    run_ctx = verify_stored_migration_run_context(ctx.store, run, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    _, decided_us = verify_delivery_mode_decision(s15_ctx, slot("delivery_mode_decision"), expected_run=run, run_ctx_dict=run_ctx)
    if decided_us > man_gen_us: raise ClosedValidationError(f"{label}.delivery_mode_decision: after manifest.generated_at_utc")
    act_rec = verify_live_read_activation_receipt(store=ctx.store, activation_locator=slot("legacy_live_read_activation"), expected_run_context_locator=run, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    if _ts_us(act_rec.activation.issued_at_utc, field_name=f"{label}.activation.issued_at_utc") > man_gen_us: raise ClosedValidationError(f"{label}.legacy_live_read_activation: after manifest.generated_at_utc")
    wi = verify_slot_workload_identity(s15_ctx, slot("workload_identity_effect_proof"), expected_run=run, expected_activation_loc=slot("legacy_live_read_activation"))
    if wi.verified_us > man_gen_us: raise ClosedValidationError(f"{label}.workload_identity_effect_proof: after manifest.generated_at_utc")
    verify_stored_decomposition_tip(ctx.store, head_locator=release.decomposition_manifest_head_locator, expected_active_head_locator=release.decomposition_manifest_head_locator, manifest_locator=slot("decomposition_manifest"), expected_manifest_digest=release.decomposition_manifest_digest, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    can = manifest.tripartite_target.canonical_side
    gov1 = ctx.load_dict(slot("gov1_convergence"), "smart_ads/gov1_convergence_record/v1", None, label=f"{label}.gov1_convergence")
    verify_stored_canonical_build_chain(
        ctx.store, wheel_locator=can.wheel, wheel_digest=can.wheel_digest, build_provenance_locator=can.build_provenance_locator,
        wheel_boundary_report_locator=dict_locator(gov1, "wheel_boundary_report_locator", "smart_ads/wheel_boundary_report/v1", label=f"{label}.gov1"),
        certification_7a_locator=slot("certification_7a"), gov1_convergence_locator=slot("gov1_convergence"),
        expected_run_locator=run, expected_commit_sha=can.commit_sha, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    if _ts_us(gov1["converged_at_utc"], field_name=f"{label}.gov1_convergence.converged_at_utc") > man_gen_us: raise ClosedValidationError(f"{label}.gov1_convergence: after manifest.generated_at_utc")
    pair = verify_slots_7b_pair(s15_ctx, expected_run=run, cand_proof_loc=slot("candidate_live_call_7b_effect_proof"), ref_proof_loc=slot("reference_live_call_7b_effect_proof"), cert_7b_loc=slot("certification_7b"), expected_gate3_loc=slot("gate3_selection"), expected_fingerprint=g4.certified_fingerprint_digest)
    if pair.cert_7b_ts_us > man_gen_us: raise ClosedValidationError(f"{label}.certification_7b: after manifest.generated_at_utc")
    gate3 = verify_slot_gate3_selection(s15_ctx, slot("gate3_selection"), expected_run=run, expected_cert_7b=pair.fingerprint_digest, expected_fingerprint=g4.certified_fingerprint_digest, cand_executed_us=pair.cand_executed_us, ref_executed_us=pair.ref_executed_us)
    _verify_s16_7b_recomputation(s15_ctx, pair, gate3.resolved_state, getattr(ctx, "cert_7b_algorithm_digests", None))
    sp = ctx.model(slot("seam_parity"), SeamParityRecord, label=f"{label}.seam_parity")
    for name, value in (("legacy_seam_release_digest", release.locator().content_digest), ("seam_contract_digest", release.seam_contract_digest), ("wheel_digest", manifest.tripartite_target.canonical_side.wheel_digest), ("parity_status", "PASS")): require_equal(getattr(sp, name), value, field_name=f"{label}.seam_parity.{name}")
    for name, exp in (("migration_run_context_locator", run), ("legacy_seam_release_locator", release.locator()), ("decomposition_manifest_locator", slot("decomposition_manifest")), ("decomposition_manifest_head_locator", release.decomposition_manifest_head_locator), ("seam_contract_locator", release.seam_contract_locator), ("wheel_build_provenance_locator", manifest.tripartite_target.canonical_side.build_provenance_locator)): same_locator(getattr(sp, name), exp, field_name=f"{label}.seam_parity.{name}")
    if _ts_us(sp.evaluated_at_utc, field_name=f"{label}.seam_parity.evaluated_at_utc") > man_gen_us: raise ClosedValidationError(f"{label}.seam_parity.evaluated_at_utc: after manifest.generated_at_utc")
    return run_ctx


def _verify_s16_shadow_and_rollback(
    ctx: Any, g4: Gate4VerificationRecord, manifest: MigrationManifest, release: LegacySeamRelease, target: Any, man_gen_us: int, mvr_clock: ClockAttestation, *, label: str,
) -> None:
    slot, run = manifest.slot_locator, manifest.migration_run_context_locator
    sa = verify_shadow_acceptance_record(
        store=ctx.store, record_locator=slot("shadow_acceptance"), clock=mvr_clock, resolved_live_certification=None, require_live_certification_state=False,
        current_live_certification_head_bytes=ctx.store.get_bytes(g4.live_certification_head_locator.object_ref),
        current_live_certification_head_locator=g4.live_certification_head_locator,
        expected_operator_key_ids=ctx.shadow_operator_key_ids, expected_effect_key_ids=ctx.shadow_effect_key_ids,
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, allow_unpinned=ctx.allow_unpinned)
    act = sa.activation.activation
    for name, obs, exp in (("effect_proof", sa.record.shadow_mode_effect_proof_locator, slot("shadow_mode_effect_proof")), ("proof_set", sa.record.operational_read_proof_set_locator, slot("operational_read_proof_set")), ("run", sa.record.migration_run_context_locator, run), ("head", sa.record.live_certification_head_locator, g4.live_certification_head_locator), ("seam_parity", act.seam_parity_record_locator, slot("seam_parity")), ("seam_release", act.legacy_seam_release_locator, release.locator()), ("feature_flag", act.consumer_feature_flag_contract_locator, target.consumer_feature_flag_contract_locator)):
        same_locator(obs, exp, field_name=f"{label}.shadow_acceptance.{name}")
    for name, obs, exp in (("head_epoch", sa.record.live_certification_head_epoch, g4.live_certification_head_epoch), ("certified_fingerprint_digest", sa.record.certified_fingerprint_digest, g4.certified_fingerprint_digest), ("tenant_ref", act.tenant_ref, target.tenant_ref), ("binding_ref", act.binding_ref, target.binding_ref), ("consumer_repository", act.consumer_repository, target.consumer_repository), ("consumer_commit_sha", act.consumer_commit_sha, target.consumer_commit_sha), ("feature_flag_digest", act.consumer_feature_flag_contract_digest, target.consumer_feature_flag_contract_locator.content_digest), ("flag_key", act.flag_key, target.flag_key), ("routing_target", act.routing_target, target.routing_target)):
        require_equal(obs, exp, field_name=f"{label}.shadow_acceptance.{name}")
    if _ts_us(sa.record.accepted_at_utc, field_name=f"{label}.shadow_acceptance.accepted_at_utc") > man_gen_us:
        raise ClosedValidationError(f"{label}.shadow_acceptance.accepted_at_utc: after manifest.generated_at_utc")
    shadow_rb = ctx.model(act.consumer_deployment_readback_locator, ConsumerDeploymentReadback, label=f"{label}.shadow_readback")
    same_locator(shadow_rb.locator(), act.consumer_deployment_readback_locator, field_name=f"{label}.shadow_readback.locator")
    ctx.require_signer(shadow_rb, "hermes_deployment_surface_verifier", label=f"{label}.shadow_readback")
    dep = verify_slot_deployment_config(_s15_ctx_from_s16(ctx), slot("deployment_config_effect_proof"), expected_run=run, expected_wi_proof_loc=slot("workload_identity_effect_proof"), expected_repo=target.consumer_repository, expected_commit_sha=target.consumer_commit_sha, expected_readback=shadow_rb)
    if dep.verified_us > man_gen_us:
        raise ClosedValidationError(f"{label}.deployment_config_effect_proof: after manifest.generated_at_utc")
    rb = verify_rollback_test_receipt(store=ctx.store, receipt_locator=slot("rollback_test_receipt"), clock=mvr_clock, expected_role_key_ids=ctx.rollback_role_key_ids, signature_verifier=ctx.verifier, require_signed=ctx.require_signed, allow_unpinned=ctx.allow_unpinned, expected_clock_key_id=ctx.clock_key_id)
    for name, obs, exp in (("effect_proof", rb.receipt.rollback_test_effect_proof_locator, slot("rollback_test_effect_proof")), ("toggle_effect", rb.toggle_result_verified.effect_proof_locator, slot("rollback_test_effect_proof")), ("shadow_acceptance", rb.receipt.shadow_acceptance_locator, slot("shadow_acceptance")), ("run", rb.receipt.migration_run_context_locator, run)):
        same_locator(obs, exp, field_name=f"{label}.rollback_test_receipt.{name}")
    if _ts_us(rb.receipt.completed_at_utc, field_name=f"{label}.rollback_test_receipt.completed_at_utc") > man_gen_us:
        raise ClosedValidationError(f"{label}.rollback_test_receipt.completed_at_utc: after manifest.generated_at_utc")


def _verify_g4_release_and_closure(
    ctx: Any, g4: Gate4VerificationRecord, manifest: MigrationManifest, target: Any, mvr: ManifestValidationRecord, man_gen_us: int, mvr_clock: ClockAttestation, *, label: str,
) -> LegacySeamRelease:
    release = ctx.model(g4.legacy_seam_release_locator, LegacySeamRelease, label=f"{label}.legacy_seam_release")
    same_locator(release.locator(), g4.legacy_seam_release_locator, field_name=f"{label}.legacy_seam_release.locator")
    ctx.require_signer(release, "protected_release_verifier", label=f"{label}.legacy_seam_release")
    leg = manifest.tripartite_target.legacy_side
    same_locator(g4.legacy_seam_release_locator, leg.legacy_seam_release_locator, field_name=f"{label}.legacy_seam_release_locator")
    same_locator(release.migration_run_context_locator, g4.migration_run_context_locator, field_name=f"{label}.legacy_seam_release.migration_run_context_locator")
    same_locator(release.decomposition_manifest_locator, manifest.slot_locator("decomposition_manifest"), field_name=f"{label}.legacy_seam_release.decomposition_manifest_locator")
    same_locator(release.seam_contract_locator, leg.seam_contract_locator, field_name=f"{label}.legacy_seam_release.seam_contract_locator")
    require_equal(release.seam_contract_digest, leg.seam_contract_digest, field_name=f"{label}.legacy_seam_release.seam_contract_digest")
    require_equal(release.protected_release_identity.commit_sha, leg.commit_sha, field_name=f"{label}.legacy_seam_release.commit_sha")
    require_equal(release.seam_git_artifact, leg.seam_git_artifact, field_name=f"{label}.legacy_seam_release.seam_git_artifact")
    run_ctx = _verify_s16_prereq_slots(ctx, g4, manifest, release, man_gen_us, label=label)
    verify_git_commit_parent_chain(ctx.store, release.parent_edge_chain, release_identity=release.protected_release_identity, baseline_identity=release.baseline_identity, baseline_commit_object_ref=release.baseline_commit_object_ref)
    verify_stored_legacy_merge_evidence(ctx.store, release.protected_merge_evidence_locator, expected_repository="mbras-tech/mbras-campaigns", expected_protected_ref=release.protected_ref, expected_pr_number=release.pr_number, expected_reviewed_head_sha=release.reviewed_head_sha, expected_protected_merge_sha=release.protected_release_identity.commit_sha, expected_adr_git_identity=run_ctx["approved_adr_git_identity"], expected_branch_policy_digest=release.branch_policy_digest, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    _verify_s16_shadow_and_rollback(ctx, g4, manifest, release, target, man_gen_us, mvr_clock, label=label)
    proof_set = ctx.model(manifest.slot_locator("operational_read_proof_set"), OperationalReadProofSet, label=f"{label}.operational_read_proof_set")
    same_locator(proof_set.locator(), manifest.slot_locator("operational_read_proof_set"), field_name=f"{label}.operational_read_proof_set.locator")
    derived = compute_manifest_derived_digests(ctx, manifest, g4.manifest_locator, operational_read_effect_proof_locators=proof_set.operational_read_effect_proof_locators, conductor_blob_mode="require")
    check_validator_identity(mvr, None)
    if [canonicalize_jcs(loc.to_dict()) for loc in mvr.resolved_locator_set] != [canonicalize_jcs(loc.to_dict()) for loc in derived.resolved_locator_set]:
        raise ClosedValidationError(f"{label}.mvr.resolved_locator_set: differs from recomputed manifest closure")
    for attr in ("resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest", "rollback_receipt_digest"):
        require_equal(getattr(mvr, attr), getattr(derived, attr), field_name=f"{label}.mvr.{attr}")
    return release


def verify_gate4_readiness_predecessors(ctx: Any, g4: Gate4VerificationRecord, manifest: MigrationManifest, target_obj: Any, cut_proof: Mapping[str, Any], cut_auth: Mapping[str, Any], g4_clk_ts_us: int, man_gen_us: int, cert_until_us: int, *, label: str) -> None:
    """Verify Gate-4 readiness chain predecessors, resolved input set, and cross-effect authorization/nonce non-reuse."""
    mvr, pay, att, mvr_clk = _check_mvr_and_pay_for_g4(ctx, g4, g4_clk_ts_us, man_gen_us, cert_until_us, label=label)
    require_equal(g4.manifest_validation_record_digest, mvr.locator().content_digest, field_name=f"{label}.mvr.locator_digest")
    release = _verify_g4_release_and_closure(ctx, g4, manifest, target_obj, mvr, man_gen_us, mvr_clk.clock, label=label)
    att_proof, att_auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=g4.readiness_attestation_effect_proof_locator, expected_action=_ACTION, expected_dag_slot=_SLOT,
        expected_result_schema=ReadinessAttestation.SCHEMA, expected_result_locator=att.locator(), subject_validator=lambda subj: validate_readiness_attestation_subject(subj, att),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(_READINESS_EFFECT_ROLES),
        required_predecessor_types=_PREDECESSOR_TYPES, allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=g4_clk_ts_us)
    require_exact_predecessors(att_auth, (g4.readiness_attestation_payload_locator, g4.manifest_locator, g4.manifest_validation_record_locator), label=f"{label}.att_auth")
    for key, schema in (("authorization_locator", AuthorizationReceipt.SCHEMA), ("reservation_locator", AuthorizationReservationRecord.SCHEMA)):
        same_locator(getattr(att, key), dict_locator(att_proof, key, schema, label=_SLOT), field_name=f"{label}.att.{key}")
    target = ReadinessAttestationTarget.from_dict(require_mapping(att_auth["subject"], label=f"{label}.att.subject"))
    for name in ("migration_run_context_locator", "manifest_locator", "manifest_digest", "manifest_validation_record_locator", "manifest_validation_record_digest", "readiness_attestation_payload_locator", "resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest"):
        require_equal(getattr(target, name), getattr(g4, name), field_name=f"{label}.att_target.{name}")
    require_equal(target.readiness_attestation_payload_digest, g4.readiness_attestation_payload_locator.content_digest, field_name=f"{label}.att_target.pay_digest")
    resv, exe = chain_record(ctx, att_proof, "reservation_locator", AuthorizationReservationRecord, label=_SLOT), chain_record(ctx, att_proof, "execution_locator", ExecutionReceipt, label=_SLOT)
    times = (mvr_clk.timestamp_us, _ts_us(pay.finalized_at_utc, field_name="pay.final"), _ts_us(att_auth["issued_at_utc"], field_name="att.auth"), _ts_us(resv["reserved_at_utc"], field_name="att.resv"), _ts_us(att.attested_at_utc, field_name="att.ts"), _ts_us(exe["executed_at_utc"], field_name="att.exe"))
    if any(a > b for a, b in zip(times, times[1:])):
        raise ClosedValidationError(f"{label}: readiness attestation chronology violated")
    cut_auth_loc = ArtifactLocator.from_dict(cut_proof["authorization_locator"], expected_type=AuthorizationReceipt.SCHEMA)
    if canonicalize_jcs(cut_auth_loc.to_dict()) == canonicalize_jcs(att.authorization_locator.to_dict()):
        raise ClosedValidationError(f"{label}.authorization_locator: reuses readiness attestation authorization")
    if cut_auth["single_use_nonce"] == att_auth["single_use_nonce"]:
        raise ClosedValidationError(f"{label}.single_use_nonce: reuses readiness attestation single_use_nonce")
    if _s16_key_id(cut_auth) is not None and _s16_key_id(cut_auth) == _s16_key_id(att_auth):
        raise ClosedValidationError(f"{label}.authorization.integrity.key_id: must be independent of readiness_authorizer")
    g4_kid = _s16_key_id(g4)
    if g4_kid is not None and any(_s16_key_id(rec) == g4_kid for rec in (mvr, pay, att)):
        raise ClosedValidationError(f"{label}.gate4.integrity.key_id: must be independent of readiness records")
    expected_inputs = sort_artifact_locators((manifest.migration_run_context_locator, manifest.locator(), mvr.locator(), pay.locator(), att.locator(), g4.readiness_attestation_effect_proof_locator, manifest.live_certification_head_locator, manifest.slot_locator("live_certification_certificate"), release.locator(), g4.gate4_freshness_profile_locator), field_name=f"{label}.expected_resolved_input_locator_set")
    if [canonicalize_jcs(loc.to_dict()) for loc in g4.resolved_input_locator_set] != [canonicalize_jcs(loc.to_dict()) for loc in expected_inputs]:
        raise ClosedValidationError(f"{label}.resolved_input_locator_set: must match verified Gate-4 input locators")


def verify_manifest_deployment_config_slot(ctx: Any, manifest: MigrationManifest, *, expected_repo: str, expected_commit_sha: str, label: str) -> tuple[ArtifactLocator, DeploymentConfigExecutionResult]:
    """Verify manifest slot-8 `deployment_config_effect_proof` and its `DeploymentConfigExecutionResult`."""
    dep_proof_loc, wi_proof_loc = manifest.slot_locator("deployment_config_effect_proof"), manifest.slot_locator("workload_identity_effect_proof")
    dep_ep = ctx.load_dict(dep_proof_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=f"{label}.deployment_config_effect_proof")
    dep_res_loc = ArtifactLocator.from_dict(dep_ep["action_result_locator"], expected_type=DeploymentConfigExecutionResult.SCHEMA)
    dep_res = ctx.model(dep_res_loc, DeploymentConfigExecutionResult, label=f"{label}.deployment_config_result")
    same_locator(dep_res.locator(), dep_res_loc, field_name=f"{label}.deployment_config_result.locator")
    ctx.require_signer(dep_res, "deployment_verifier", label=f"{label}.deployment_config_result")
    dep_proof, dep_auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=dep_proof_loc, expected_action="deployment_config_apply", expected_dag_slot="deployment_config_effect_proof",
        expected_result_schema=DeploymentConfigExecutionResult.SCHEMA, expected_result_locator=dep_res_loc, subject_validator=lambda subj: validate_deployment_subject(DeploymentTarget.from_dict(subj), dep_res, require_signed=ctx.require_signed),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(_DEPLOYMENT_EFFECT_ROLES), required_predecessor_types=(EffectProof.SCHEMA,), allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=_ts_us(manifest.generated_at_utc, field_name=f"{label}.manifest.generated_at_utc"))
    same_locator(dict_locator(dep_auth, "migration_run_context_locator", "smart_ads/migration_run_context/v1", label=f"{label}.dep_auth"), manifest.migration_run_context_locator, field_name=f"{label}.dep_auth.migration_run_context_locator")
    require_exact_predecessors(dep_auth, (wi_proof_loc,), label=f"{label}.deployment_config_effect_proof.authorization")
    same_locator(DeploymentTarget.from_dict(dep_auth["subject"]).workload_identity_effect_proof_locator, wi_proof_loc, field_name=f"{label}.deployment_target.workload_identity_effect_proof_locator")
    if _ts_us(dep_res.verified_at_utc, field_name=f"{label}.dep_res.verified_at_utc") > _ts_us(dep_proof["verified_at_utc"], field_name=f"{label}.dep_proof.verified_at_utc"):
        raise ClosedValidationError(f"{label}.deployment_config_result.verified_at_utc: must not be after deployment_config_effect_proof.verified_at_utc")
    same_locator(dep_res.migration_run_context_locator, manifest.migration_run_context_locator, field_name=f"{label}.deployment_config_result.migration_run_context_locator")
    for nm, obs, exp in (("consumer_repository", dep_res.consumer_repository, expected_repo), ("consumer_commit_sha", dep_res.consumer_commit_sha, expected_commit_sha), ("verification_status", dep_res.verification_status, DEPLOYMENT_RESULT_VERIFIED_STATUS)):
        require_equal(obs, exp, field_name=f"{label}.deployment_config_result.{nm}")
    return dep_res_loc, dep_res


def _eq(obs: object, exp: object, fn: str) -> None:
    same_locator(obs, exp, field_name=fn) if isinstance(exp, ArtifactLocator) else require_equal(obs, exp, field_name=fn)  # type: ignore[arg-type]


def _verify_snapshot_promotion_cas(snap7b: PrivateRegistrySnapshot, op_snap: PrivateRegistrySnapshot, promoted: set[tuple[str, str]], times: tuple[str, ...], *, label: str) -> int:
    for attr in ("tenant_ref", "resource_ref_mapping_version", "key_identity", "domain_separator", "resource_mapping_contract_digest", "bindings", "authorized_scopes"):
        require_equal(getattr(op_snap, attr), getattr(snap7b, attr), field_name=f"{label}.auth_snapshot.{attr}")
    if op_snap.snapshot_id == snap7b.snapshot_id or len(op_snap.capabilities) != len(snap7b.capabilities):
        raise ClosedValidationError(f"{label}.auth_snapshot: promoted operational snapshot id or capability count invalid")
    for c7, co in zip(snap7b.capabilities, op_snap.capabilities, strict=True):
        exp = replace(c7, state="live_certified") if (c7.capability_ref, c7.resource_scope_ref) in promoted else c7
        if co != exp:
            raise ClosedValidationError(f"{label}.auth_snapshot: invalid capability transition or unrelated mutation for {(c7.capability_ref, c7.resource_scope_ref)!r}")
    op_iss_us, s7b_us = _ts_us(op_snap.issued_at_utc, field_name=f"{label}.op.iss"), _ts_us(snap7b.issued_at_utc, field_name=f"{label}.s7b.iss")
    ts_us = tuple(_ts_us(t, field_name=f"{label}.promo.ts[{i}]") for i, t in enumerate(times))
    if not ts_us or ts_us[-1] < max(ts_us[:-1], default=ts_us[-1]) or op_iss_us < max(s7b_us, *ts_us):
        raise ClosedValidationError(f"{label}.auth_snapshot: promoted operational snapshot must succeed 7B transition and prior snapshot")
    return op_iss_us

def resolve_cutover_certified_driver(ctx: Any, cutover: Any, *, label: str) -> tuple[Certification7BRecord, AdmittedCollection, ArtifactLocator, PrivateRegistrySnapshot]:
    """Resolve cutover's certified `(cert7b, adm, op_snap_loc, op_snap)` across 7B -> live promotion & op-read proof set."""
    head = ctx.load_dict(cutover.live_certification_head_locator, "smart_ads/live_certification_head/v1", None, label=f"{label}.head")
    ctx.require_dict_signer(head, "certification_head_service", label=f"{label}.head")
    trn = ctx.load_dict(dict_locator(head, "transition_locator", "smart_ads/live_certification_transition/v1", label=f"{label}.head"), "smart_ads/live_certification_transition/v1", None, label=f"{label}.transition")
    ctx.require_dict_signer(trn, "certification_transition_authority", label=f"{label}.transition")
    trn_kind = trn.get("transition_kind")
    exp_prior_state = "fixture_certified" if trn_kind == "initial" else ("live_certified" if trn_kind == "recertification" else None)
    if exp_prior_state is None: raise ClosedValidationError(f"{label}.transition.transition_kind: invalid {trn_kind!r}")
    cert7b = ctx.model(dict_locator(trn, "certification_7b_locator", Certification7BRecord.SCHEMA, label=f"{label}.transition"), Certification7BRecord, label=f"{label}.cert7b")
    adm = ctx.model(cert7b.candidate_execution.admitted_collection_locator, AdmittedCollection, label=f"{label}.admitted")
    cand, snap7b_loc = cert7b.candidate_execution, adm.registry_snapshot_locator
    for name, obs, exp in (("collection_purpose", adm.collection_purpose, "live_verification_7b"), ("tenant_ref", adm.tenant_ref, cutover.tenant_ref), ("binding_ref", adm.binding_ref, cutover.binding_ref), ("resource_scope_ref", adm.resource_scope_ref, cert7b.canonical_query_contract.resource_scope_ref), ("driver_id", adm.driver_id, cand.driver_id), ("driver_contract_digest", adm.driver_contract_digest, cand.driver_contract_digest), ("driver_contract_locator", adm.driver_contract_locator, cand.driver_contract_locator), ("registry_snapshot_digest", adm.registry_snapshot_digest, snap7b_loc.content_digest)): _eq(obs, exp, f"{label}.admitted.{name}")
    snap7b = ctx.model(snap7b_loc, PrivateRegistrySnapshot, label=f"{label}.snap_7b")
    ctx.require_signer(snap7b, "registry_publisher", label=f"{label}.snap_7b")
    for cap_ref in adm.requested_capabilities:
        c7 = snap7b.get_capability(cap_ref, adm.resource_scope_ref)
        for nm, obs, exp in (("state", c7.state, exp_prior_state), ("driver_id", c7.driver_id, cand.driver_id), ("driver_contract_digest", c7.driver_contract_digest, cand.driver_contract_digest)): _eq(obs, exp, f"{label}.snap_7b.{nm}")
    man = ctx.model(ctx.model(cutover.gate4_verification_record_locator, Gate4VerificationRecord, label=f"{label}.gate4").manifest_locator, MigrationManifest, label=f"{label}.manifest")
    ps = ctx.model(man.slot_locator("operational_read_proof_set"), OperationalReadProofSet, label=f"{label}.proof_set")
    same_locator(ps.live_certification_head_locator, cutover.live_certification_head_locator, field_name=f"{label}.proof_set.head")
    op_loc: ArtifactLocator | None = None
    adm_times: list[int] = []
    for idx, ev_loc in enumerate(ps.operational_read_evidence_locators):
        ev = ctx.model(ev_loc, OperationalReadEvidence, label=f"{label}.op_read[{idx}]")
        ev_adm = ctx.model(ev.admitted_collection_locator, AdmittedCollection, label=f"{label}.op_read[{idx}].adm")
        for nm, obs, exp in (("driver_id", ev_adm.driver_id, cand.driver_id), ("driver_contract_digest", ev_adm.driver_contract_digest, cand.driver_contract_digest), ("reg_locator", ev_adm.registry_snapshot_locator, ev.registry_snapshot_locator), ("reg_digest", ev.registry_snapshot_digest, ev.registry_snapshot_locator.content_digest)): _eq(obs, exp, f"{label}.op_read[{idx}].{nm}")
        op_loc = ev.registry_snapshot_locator if op_loc is None else op_loc
        same_locator(ev.registry_snapshot_locator, op_loc, field_name=f"{label}.op_read[{idx}].registry_snapshot_locator")
        adm_times.append(_ts_us(ev_adm.admitted_at_utc, field_name=f"{label}.op_read[{idx}].admitted_at_utc"))
    if op_loc is None: raise ClosedValidationError(f"{label}.proof_set: empty operational_read_evidence_locators")
    if trn_kind == "initial" and op_loc == snap7b_loc: raise ClosedValidationError(f"{label}.auth_snapshot: initial transition requires promoted live_certified snapshot")
    op_snap = ctx.model(op_loc, PrivateRegistrySnapshot, label=f"{label}.auth_snapshot")
    ctx.require_signer(op_snap, "registry_publisher", label=f"{label}.auth_snapshot")
    promo_ts = (cand.retrieved_at_utc, cert7b.reference_execution.retrieved_at_utc, trn["finalized_at_utc"])
    if _ts_us(promo_ts[2], field_name=f"{label}.trn.fin") < max(_ts_us(promo_ts[0], field_name=f"{label}.cand.ret"), _ts_us(promo_ts[1], field_name=f"{label}.ref.ret")):
        raise ClosedValidationError(f"{label}.transition.finalized_at_utc: precedes 7B candidate/reference retrieval")
    op_iss_us = _verify_snapshot_promotion_cas(snap7b, op_snap, {(c, adm.resource_scope_ref) for c in adm.requested_capabilities}, promo_ts, label=label) if op_loc != snap7b_loc else _ts_us(op_snap.issued_at_utc, field_name=f"{label}.op.iss")
    if any(t < op_iss_us for t in adm_times): raise ClosedValidationError(f"{label}.auth_snapshot: issued after operational read admission")
    for cap_ref in adm.requested_capabilities:
        co = op_snap.get_capability(cap_ref, adm.resource_scope_ref)
        for nm, obs, exp in (("state", co.state, "live_certified"), ("driver_id", co.driver_id, cand.driver_id), ("driver_contract_digest", co.driver_contract_digest, cand.driver_contract_digest)): _eq(obs, exp, f"{label}.auth_snapshot.{nm}")
    return cert7b, adm, op_loc, op_snap

def _check_op_read_prereqs(ctx: Any, cutover: Any, adm: AdmittedCollection, cr_adm: AdmittedCollection, cand: Any, adm_clk: BoundClock, prior_snap: PrivateRegistrySnapshot, *, label: str) -> None:
    g4 = ctx.model(cutover.gate4_verification_record_locator, Gate4VerificationRecord, label=f"{label}.g4")
    man = ctx.model(g4.manifest_locator, MigrationManifest, label=f"{label}.man")
    head = ctx.load_dict(cutover.live_certification_head_locator, "smart_ads/live_certification_head/v1", None, label=f"{label}.head")
    pr, sl = cr_adm.purpose_prerequisite_locators, man.slot_locator
    for nm, obs, exp in (("head", pr.live_certification_head_locator, cutover.live_certification_head_locator), ("transition", pr.live_certification_transition_locator, sl("live_certification_transition")), ("certificate", pr.live_certification_certificate_locator, sl("live_certification_certificate")), ("head.transition", pr.live_certification_transition_locator, dict_locator(head, "transition_locator", "smart_ads/live_certification_transition/v1", label=label)), ("head.certificate", pr.live_certification_certificate_locator, dict_locator(head, "certificate_locator", "smart_ads/live_certification_certificate/v1", label=label)), ("legacy_step2", pr.legacy_step2_evidence_locator, adm.purpose_prerequisite_locators.legacy_step2_evidence_locator), ("activation", pr.live_read_activation_receipt_locator, sl("legacy_live_read_activation")), ("wi_proof", pr.workload_identity_effect_proof_locator, sl("workload_identity_effect_proof")), ("dep_proof", pr.deployment_effect_proof_locator, sl("deployment_config_effect_proof"))):
        same_locator(obs, exp, field_name=f"{label}.prereq.{nm}")  # type: ignore[arg-type]
    g3 = verify_gate3_selection_chain(store=ctx.store, selection_locator=pr.gate3_operational_renewal_locator, expected_run_context_locator=cutover.migration_run_context_locator, expected_driver_contract_locator=cand.driver_contract_locator, expected_canonical_query_digest=cr_adm.canonical_query_digest, expected_scope_ref=adm.resource_scope_ref, expected_resource_mapping_digest=prior_snap.resource_mapping_contract_digest, clock=adm_clk.clock, pre_dispatch_check=True, signature_verifier=ctx.verifier, require_signed=ctx.require_signed).resolved_state
    for nm, obs, exp in (("selection_role", g3.selection_role, "operational_renewal"), ("fingerprint", g3.certification_fingerprint_digest, g4.certified_fingerprint_digest)): _eq(obs, exp, f"{label}.gate3.{nm}")
    cert = ctx.load_dict(pr.live_certification_certificate_locator, LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, None, label=f"{label}.cert")
    if adm_clk.lower_us < _ts_us(cert["issued_at_utc"], field_name=f"{label}.cert.iss") or adm_clk.upper_us > _ts_us(cert["valid_until_utc"], field_name=f"{label}.cert.unt") or adm_clk.lower_us < _ts_us(prior_snap.issued_at_utc, field_name=f"{label}.snap.iss") or adm_clk.upper_us > _ts_us(prior_snap.valid_until_utc, field_name=f"{label}.snap.unt"):
        raise ClosedValidationError(f"{label}: certificate or registry snapshot expired at disqualifying collection admission")

def verify_disqualifying_collection_result(
    ctx: Any, ev_loc: ArtifactLocator, cutover: Any, cert7b: Certification7BRecord, adm: AdmittedCollection,
    prior_snap_loc: ArtifactLocator, prior_snap: PrivateRegistrySnapshot, capability_ref: str, *, cutover_upper_us: int, inv_ts_us: int, label: str,
) -> int:
    """Verify failing `collection_result/v1` from operational execution pinned to certified driver, renewal & prior snapshot."""
    cr = ctx.model(ev_loc, CollectionResult, label=label)
    cr_adm = ctx.model(cr.admitted_collection_locator, AdmittedCollection, label=f"{label}.admitted")
    same_locator(ArtifactLocator.for_canonical_bytes(AdmittedCollection.SCHEMA, canonicalize_jcs(cr_adm.to_dict())), cr.admitted_collection_locator, field_name=f"{label}.admitted_collection_locator")
    require_equal(cr.admitted_collection_digest, cr.admitted_collection_locator.content_digest, field_name=f"{label}.admitted_collection_digest")
    if (cr_adm.collection_purpose, cr.call_side) != ("operational_read", "operational"): raise ClosedValidationError(f"{label}: collection result must be operational_read/operational")
    require_equal(cr.requested_capabilities, cr_adm.requested_capabilities, field_name=f"{label}.requested_capabilities")
    if capability_ref not in cr_adm.requested_capabilities: raise ClosedValidationError(f"{label}: collection result does not request invalidated capability {capability_ref!r}")
    cand, res_caps = cert7b.candidate_execution, [prior_snap.get_capability(c, cr_adm.resource_scope_ref) for c in cr_adm.requested_capabilities]
    for rc in res_caps:
        for nm, obs, exp in (("state", rc.state, "live_certified"), ("driver_id", rc.driver_id, cand.driver_id), ("driver_contract_digest", rc.driver_contract_digest, cand.driver_contract_digest)): _eq(obs, exp, f"{label}.cap.{nm}")
    for name, obs, exp in (("tenant_ref", cr_adm.tenant_ref, cutover.tenant_ref), ("binding_ref", cr_adm.binding_ref, cutover.binding_ref), ("account_ref", cr_adm.account_ref, adm.account_ref), ("resource_scope_ref", cr_adm.resource_scope_ref, adm.resource_scope_ref), ("driver_id", cr_adm.driver_id, cand.driver_id), ("driver_contract_digest", cr_adm.driver_contract_digest, cand.driver_contract_digest), ("driver_contract_locator", cr_adm.driver_contract_locator, cand.driver_contract_locator), ("driver_capability_snapshot_digest", cr_adm.driver_capability_snapshot_digest, jcs_sha256([rc.to_dict() for rc in res_caps])), ("admitted.registry_snapshot_locator", cr_adm.registry_snapshot_locator, prior_snap_loc), ("admitted.registry_snapshot_digest", cr_adm.registry_snapshot_digest, prior_snap_loc.content_digest), ("registry_snapshot_locator", cr.registry_snapshot_locator, prior_snap_loc), ("registry_snapshot_digest", cr.registry_snapshot_digest, prior_snap_loc.content_digest)): _eq(obs, exp, f"{label}.{name}")
    to = cr.transport_outcome
    if not (bool(cr.normalized_errors) or not to.network_ok or (to.http_status is not None and to.http_status >= 400) or cr.normalized_fact_set is None): raise ClosedValidationError(f"{label}: non-failing collection_result is not disqualifying evidence")
    adm_clk = authenticate_bound_clock(ctx, cr_adm.clock_attestation_locator, cr_adm.admitted_at_utc, label=f"{label}.admitted")
    _check_op_read_prereqs(ctx, cutover, adm, cr_adm, cand, adm_clk, prior_snap, label=label)
    ev_us = _ts_us(cr.retrieval_context.retrieved_at_utc, field_name=f"{label}.retrieved_at_utc")
    if adm_clk.lower_us < cutover_upper_us or not (adm_clk.timestamp_us <= ev_us <= inv_ts_us) or not (cutover_upper_us <= ev_us <= inv_ts_us): raise ClosedValidationError(f"{label}: collection admission/retrieval outside [effective_cutover_at_utc, transitioned_at_utc]")
    return ev_us


__all__ = [
    "VerifiedReadinessAttestation", "chain_record", "check_s16_readback_parity", "manifest_role_subset", "outer_clock_bounds",
    "resolve_cutover_certified_driver", "verify_disqualifying_collection_result", "verify_gate4_readiness_predecessors",
    "verify_manifest_deployment_config_slot", "verify_readiness_attestation", "verify_readiness_attestation_in_context",
    "verify_s16_cutover_readback", "verify_s16_readback_evidence",
]
