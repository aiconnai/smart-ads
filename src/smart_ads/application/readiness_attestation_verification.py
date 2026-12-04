"""Store-backed readiness-attestation and Gate-4/S16 readiness-chain verifiers (ADR-0001 §§12.3, 12.6; Spec v3 §3.4)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from smart_ads.application.consumer_verification import _recompute_readback_replay_digest, _verify_consumer_git_artifact
from smart_ads.application.gate3_verification import authenticate_clock_attestation, verify_clock_monotonicity
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _ts_us, _verify_algorithm_with_sig, verify_stored_migration_run_context
from smart_ads.application.readiness_manifest_slots import S15_MANIFEST_ROLE_KEYS, S15CheckContext, dict_locator, make_s15_check_context, require_exact_predecessors
from smart_ads.application.readiness_manifest_verification import ExpectedValidatorIdentity, ManifestReplayInputs, VerifiedManifestValidation, VerifiedMigrationManifest, check_validator_identity, compute_manifest_derived_digests, require_resolved_live_certification, verify_manifest_validation_record
from smart_ads.application.reconciliation_and_fork_verification import verify_live_read_activation_receipt
from smart_ads.application.rollback_drill_checks import BoundClock, authenticate_bound_clock, require_equal, same_locator
from smart_ads.application.rollback_verification import verify_rollback_test_receipt
from smart_ads.application.shadow_proof_verification import verify_shadow_acceptance_record
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, ConsumerFeatureFlagContract, IbviAdsDelegationContract, compute_consumer_contract_digest
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, _typed_locator, sort_artifact_locators
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.gate4_cutover import GATE4_MAXIMUM_AGE_SECONDS, GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS, Gate4VerificationRecord
from smart_ads.contracts.git_provenance import GitArtifactProvenance, verify_git_provenance_against_bytes
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.pre_cutover_effects import DEPLOYMENT_RESULT_VERIFIED_STATUS, DeploymentConfigExecutionResult, DeploymentTarget, validate_deployment_subject
from smart_ads.contracts.readiness_attestation import ReadinessAttestation, ReadinessAttestationPayload, ReadinessAttestationTarget, validate_readiness_attestation_subject
from smart_ads.contracts.readiness_manifest import ManifestValidationRecord, MigrationManifest
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet, ShadowAcceptanceRecord
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort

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
    attestation: ReadinessAttestation
    attestation_locator: ArtifactLocator
    payload: ReadinessAttestationPayload
    payload_locator: ArtifactLocator
    effect_proof: Mapping[str, Any]
    effect_proof_locator: ArtifactLocator
    authorization_locator: ArtifactLocator
    authorization_nonce: str
    validation: VerifiedManifestValidation
    manifest: VerifiedMigrationManifest
    clock_lower_us: int | None
    clock_upper_us: int | None
    role_keys_pinned: bool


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


def _load_attestation(ctx: S15CheckContext, locator: object) -> tuple[ReadinessAttestation, ArtifactLocator,
                                                                         ReadinessAttestationPayload, ArtifactLocator]:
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


def _verify_effect(ctx: S15CheckContext, proof_loc: ArtifactLocator, attestation: ReadinessAttestation,
                   upper: int | None) -> tuple[dict[str, Any], dict[str, Any], ReadinessAttestationTarget]:
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=proof_loc, expected_action=_ACTION, expected_dag_slot=_SLOT,
        expected_result_schema=ReadinessAttestation.SCHEMA, expected_result_locator=attestation.locator(),
        subject_validator=lambda subj: validate_readiness_attestation_subject(subj, attestation),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed,
        expected_key_ids=ctx.effect_keys("readiness_attestation_executor"), required_predecessor_types=_PREDECESSOR_TYPES,
        allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=upper)
    target = ReadinessAttestationTarget.from_dict(require_mapping(auth["subject"], label=f"{_SLOT}.authorization.subject"))
    return proof, auth, target


def _check_bindings(attestation: ReadinessAttestation, payload: ReadinessAttestationPayload, payload_loc: ArtifactLocator,
                    proof: Mapping[str, Any], target: ReadinessAttestationTarget) -> None:
    """M9: the attestation names exactly the proof's authorization / reservation and the subject's payload."""
    for key, schema in (("authorization_locator", AuthorizationReceipt.SCHEMA),
                        ("reservation_locator", AuthorizationReservationRecord.SCHEMA)):
        same_locator(getattr(attestation, key), dict_locator(proof, key, schema, label=_SLOT), field_name=f"{_ATT}.{key}")
    same_locator(target.readiness_attestation_payload_locator, payload_loc, field_name=f"{_TARGET}.readiness_attestation_payload_locator")
    require_equal(target.readiness_attestation_payload_digest, payload_loc.content_digest,
                  field_name=f"{_TARGET}.readiness_attestation_payload_digest")
    require_equal(attestation.payload_digest, payload_loc.content_digest, field_name=f"{_ATT}.payload_digest")


def _check_digest_parity(doc: Any, label: str, validation: VerifiedManifestValidation) -> None:
    """Exact run / manifest / validation / M3 digest parity of the payload or subject with the verified chain."""
    vm = validation.manifest
    same_locator(doc.migration_run_context_locator, vm.run_context_locator, field_name=f"{label}.migration_run_context_locator")
    same_locator(doc.manifest_locator, vm.manifest_locator, field_name=f"{label}.manifest_locator")
    same_locator(doc.manifest_validation_record_locator, validation.record_locator,
                 field_name=f"{label}.manifest_validation_record_locator")
    require_equal(doc.manifest_validation_record_digest, validation.record_locator.content_digest,
                  field_name=f"{label}.manifest_validation_record_digest")
    for member, attr in _DIGEST_MEMBERS:
        require_equal(getattr(doc, member), getattr(vm, attr), field_name=f"{label}.{member}")


def _check_chronology(ctx: S15CheckContext, validation: VerifiedManifestValidation, payload: ReadinessAttestationPayload,
                      attestation: ReadinessAttestation, chain: tuple[Mapping[str, Any], ...], upper: int | None) -> None:
    """M9: validated <= finalized <= auth.issued <= reserved <= attested <= executed (never vs auth.valid_until, m1)."""
    proof, auth = chain
    reservation = chain_record(ctx, proof, "reservation_locator", AuthorizationReservationRecord, label=_SLOT)
    execution = chain_record(ctx, proof, "execution_locator", ExecutionReceipt, label=_SLOT)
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


def _check_mvr_and_pay_for_g4(
    ctx: Any, g4: Gate4VerificationRecord, g4_clk_ts_us: int, man_gen_us: int, cert_until_us: int, *, label: str,
) -> tuple[ManifestValidationRecord, ReadinessAttestationPayload, ReadinessAttestation, BoundClock]:
    mvr = ctx.model(g4.manifest_validation_record_locator, ManifestValidationRecord, label=f"{label}.manifest_validation_record")
    same_locator(mvr.locator(), g4.manifest_validation_record_locator, field_name=f"{label}.mvr.locator")
    ctx.require_signer(mvr, "readiness_validator", label=f"{label}.manifest_validation_record")
    require_equal(mvr.validation_status, "PASS", field_name=f"{label}.mvr.validation_status")
    for name, g4_name in (
        ("migration_run_context_locator", "migration_run_context_locator"), ("manifest_locator", "manifest_locator"),
        ("manifest_digest", "manifest_digest"), ("observed_live_certification_head_locator", "live_certification_head_locator"),
        ("observed_live_certification_head_epoch", "live_certification_head_epoch"),
        ("observed_live_certification_head_digest", "live_certification_head_digest"),
        ("resolved_graph_digest", "resolved_graph_digest"), ("tripartite_equality_digest", "tripartite_equality_digest"),
        ("effect_proof_set_digest", "effect_proof_set_digest"),
    ):
        require_equal(getattr(mvr, name), getattr(g4, g4_name), field_name=f"{label}.mvr.{name}")
    mvr_clk = authenticate_bound_clock(ctx, mvr.clock_attestation_locator, mvr.validated_at_utc, label=f"{label}.mvr")
    if not (man_gen_us <= mvr_clk.timestamp_us <= g4_clk_ts_us) or mvr_clk.upper_us >= cert_until_us:
        raise ClosedValidationError(f"{label}.mvr.validated_at_utc: chronology or certificate bound violated")
    pay = ctx.model(g4.readiness_attestation_payload_locator, ReadinessAttestationPayload, label=f"{label}.readiness_payload")
    same_locator(pay.locator(), g4.readiness_attestation_payload_locator, field_name=f"{label}.readiness_payload.locator")
    ctx.require_signer(pay, "readiness_validator", label=f"{label}.readiness_payload")
    require_equal(pay.payload_status, _PAYLOAD_STATUS, field_name=f"{label}.readiness_payload.payload_status")
    for name in ("migration_run_context_locator", "manifest_locator", "manifest_digest", "manifest_validation_record_locator",
                 "resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest"):
        require_equal(getattr(pay, name), getattr(g4, name), field_name=f"{label}.readiness_payload.{name}")
    require_equal(pay.manifest_validation_record_digest, g4.manifest_validation_record_digest, field_name=f"{label}.readiness_payload.mvr_digest")
    att = ctx.model(g4.readiness_attestation_locator, ReadinessAttestation, label=f"{label}.readiness_attestation")
    same_locator(att.locator(), g4.readiness_attestation_locator, field_name=f"{label}.readiness_attestation.locator")
    ctx.require_signer(att, "readiness_attestor", label=f"{label}.readiness_attestation")
    require_equal(att.decision, "ready", field_name=f"{label}.readiness_attestation.decision")
    require_equal(att.payload_locator, g4.readiness_attestation_payload_locator, field_name=f"{label}.readiness_attestation.payload_locator")
    require_equal(att.payload_digest, g4.readiness_attestation_payload_locator.content_digest, field_name=f"{label}.readiness_attestation.payload_digest")
    return mvr, pay, att, mvr_clk


def _shadow_operator_keys(ctx: Any, sa_loc: ArtifactLocator, *, label: str) -> dict[str, str] | None:
    if not ctx.require_signed:
        return None
    sa_rec = ctx.model(sa_loc, ShadowAcceptanceRecord, label=f"{label}.shadow_acceptance")
    op_keys: dict[str, str] = {}
    for idx, t_loc in enumerate((*sa_rec.daily_token_locators, *sa_rec.weekly_token_locators)):
        t_doc = ctx.store.get_json_artifact(t_loc)
        ref, kid = t_doc.get("operator_principal_ref"), _s16_key_id(t_doc)
        if type(ref) is not str or kid is None or (ref in op_keys and op_keys[ref] != kid):
            raise ClosedValidationError(f"{label}.shadow_acceptance.tokens[{idx}]: invalid or inconsistent operator signer key_id")
        op_keys[ref] = kid
    return op_keys


def _verify_s16_readiness_semantics(
    ctx: Any, g4: Gate4VerificationRecord, manifest: MigrationManifest, release: LegacySeamRelease, man_gen_us: int, mvr_clock: ClockAttestation, *, label: str,
) -> None:
    slot, run = manifest.slot_locator, manifest.migration_run_context_locator
    verify_stored_migration_run_context(ctx.store, run, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    verify_live_read_activation_receipt(store=ctx.store, activation_locator=slot("legacy_live_read_activation"), expected_run_context_locator=run, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    sp = ctx.model(slot("seam_parity"), SeamParityRecord, label=f"{label}.seam_parity")
    require_equal(sp.parity_status, "PASS", field_name=f"{label}.seam_parity.parity_status")
    for name, exp in (("migration_run_context_locator", run), ("legacy_seam_release_locator", release.locator()), ("decomposition_manifest_locator", slot("decomposition_manifest")), ("seam_contract_locator", release.seam_contract_locator), ("wheel_digest", manifest.tripartite_target.canonical_side.wheel_digest)):
        same_locator(getattr(sp, name), exp, field_name=f"{label}.seam_parity.{name}") if isinstance(exp, ArtifactLocator) else require_equal(getattr(sp, name), exp, field_name=f"{label}.seam_parity.{name}")
    if _ts_us(sp.evaluated_at_utc, field_name=f"{label}.seam_parity.evaluated_at_utc") > man_gen_us:
        raise ClosedValidationError(f"{label}.seam_parity.evaluated_at_utc: after manifest.generated_at_utc")
    sa = verify_shadow_acceptance_record(
        store=ctx.store, record_locator=slot("shadow_acceptance"), clock=mvr_clock, resolved_live_certification=None, require_live_certification_state=False,
        current_live_certification_head_bytes=ctx.store.get_bytes(g4.live_certification_head_locator.object_ref),
        current_live_certification_head_locator=g4.live_certification_head_locator,
        expected_operator_key_ids=_shadow_operator_keys(ctx, slot("shadow_acceptance"), label=label), expected_effect_key_ids=None,
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, allow_unpinned=True)
    for name, obs, exp in (("effect_proof", sa.record.shadow_mode_effect_proof_locator, slot("shadow_mode_effect_proof")), ("proof_set", sa.record.operational_read_proof_set_locator, slot("operational_read_proof_set")), ("run", sa.record.migration_run_context_locator, run), ("head", sa.record.live_certification_head_locator, g4.live_certification_head_locator), ("seam_parity", sa.activation.activation.seam_parity_record_locator, slot("seam_parity")), ("seam_release", sa.activation.activation.legacy_seam_release_locator, release.locator())):
        same_locator(obs, exp, field_name=f"{label}.shadow_acceptance.{name}")
    require_equal(sa.record.live_certification_head_epoch, g4.live_certification_head_epoch, field_name=f"{label}.shadow_acceptance.head_epoch")
    require_equal(sa.record.certified_fingerprint_digest, g4.certified_fingerprint_digest, field_name=f"{label}.shadow_acceptance.certified_fingerprint_digest")
    if _ts_us(sa.record.accepted_at_utc, field_name=f"{label}.shadow_acceptance.accepted_at_utc") > man_gen_us:
        raise ClosedValidationError(f"{label}.shadow_acceptance.accepted_at_utc: after manifest.generated_at_utc")
    rb = verify_rollback_test_receipt(store=ctx.store, receipt_locator=slot("rollback_test_receipt"), clock=mvr_clock, expected_role_key_ids=None, signature_verifier=ctx.verifier, require_signed=ctx.require_signed, allow_unpinned=True, expected_clock_key_id=ctx.clock_key_id)
    for name, obs, exp in (("effect_proof", rb.receipt.rollback_test_effect_proof_locator, slot("rollback_test_effect_proof")), ("toggle_effect", rb.toggle_result_verified.effect_proof_locator, slot("rollback_test_effect_proof")), ("shadow_acceptance", rb.receipt.shadow_acceptance_locator, slot("shadow_acceptance")), ("run", rb.receipt.migration_run_context_locator, run)):
        same_locator(obs, exp, field_name=f"{label}.rollback_test_receipt.{name}")
    if _ts_us(rb.receipt.completed_at_utc, field_name=f"{label}.rollback_test_receipt.completed_at_utc") > man_gen_us:
        raise ClosedValidationError(f"{label}.rollback_test_receipt.completed_at_utc: after manifest.generated_at_utc")


def _verify_g4_release_and_closure(
    ctx: Any, g4: Gate4VerificationRecord, manifest: MigrationManifest, mvr: ManifestValidationRecord, man_gen_us: int, mvr_clock: ClockAttestation, *, label: str,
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
    _verify_s16_readiness_semantics(ctx, g4, manifest, release, man_gen_us, mvr_clock, label=label)
    proof_set = ctx.model(manifest.slot_locator("operational_read_proof_set"), OperationalReadProofSet, label=f"{label}.operational_read_proof_set")
    same_locator(proof_set.locator(), manifest.slot_locator("operational_read_proof_set"), field_name=f"{label}.operational_read_proof_set.locator")
    derived = compute_manifest_derived_digests(ctx, manifest, g4.manifest_locator, operational_read_effect_proof_locators=proof_set.operational_read_effect_proof_locators)
    check_validator_identity(mvr, None)
    if [canonicalize_jcs(loc.to_dict()) for loc in mvr.resolved_locator_set] != [canonicalize_jcs(loc.to_dict()) for loc in derived.resolved_locator_set]:
        raise ClosedValidationError(f"{label}.mvr.resolved_locator_set: differs from recomputed manifest closure")
    for attr in ("resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest", "rollback_receipt_digest"):
        require_equal(getattr(mvr, attr), getattr(derived, attr), field_name=f"{label}.mvr.{attr}")
    return release


def verify_gate4_readiness_predecessors(
    ctx: Any, g4: Gate4VerificationRecord, manifest: MigrationManifest, cut_proof: Mapping[str, Any], cut_auth: Mapping[str, Any],
    g4_clk_ts_us: int, man_gen_us: int, cert_until_us: int, *, label: str,
) -> None:
    """Verify Gate-4 readiness chain predecessors, resolved input set, and cross-effect authorization/nonce non-reuse."""
    mvr, pay, att, mvr_clk = _check_mvr_and_pay_for_g4(ctx, g4, g4_clk_ts_us, man_gen_us, cert_until_us, label=label)
    mvr_ts_us = mvr_clk.timestamp_us
    require_equal(g4.manifest_validation_record_digest, mvr.locator().content_digest, field_name=f"{label}.mvr.locator_digest")
    release = _verify_g4_release_and_closure(ctx, g4, manifest, mvr, man_gen_us, mvr_clk.clock, label=label)
    att_proof, att_auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=g4.readiness_attestation_effect_proof_locator, expected_action=_ACTION,
        expected_dag_slot=_SLOT, expected_result_schema=ReadinessAttestation.SCHEMA, expected_result_locator=att.locator(),
        subject_validator=lambda subj: validate_readiness_attestation_subject(subj, att), signature_verifier=ctx.verifier,
        require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(_READINESS_EFFECT_ROLES),
        required_predecessor_types=_PREDECESSOR_TYPES, allow_unpinned=ctx.allow_unpinned, max_verified_at_utc_us=g4_clk_ts_us)
    require_exact_predecessors(att_auth, (g4.readiness_attestation_payload_locator, g4.manifest_locator, g4.manifest_validation_record_locator), label=f"{label}.att_auth")
    for key, schema in (("authorization_locator", AuthorizationReceipt.SCHEMA), ("reservation_locator", AuthorizationReservationRecord.SCHEMA)):
        same_locator(getattr(att, key), dict_locator(att_proof, key, schema, label=_SLOT), field_name=f"{label}.att.{key}")
    target = ReadinessAttestationTarget.from_dict(require_mapping(att_auth["subject"], label=f"{label}.att.subject"))
    for name in ("migration_run_context_locator", "manifest_locator", "manifest_digest", "manifest_validation_record_locator",
                 "manifest_validation_record_digest", "readiness_attestation_payload_locator", "resolved_graph_digest",
                 "tripartite_equality_digest", "effect_proof_set_digest"):
        require_equal(getattr(target, name), getattr(g4, name), field_name=f"{label}.att_target.{name}")
    require_equal(target.readiness_attestation_payload_digest, g4.readiness_attestation_payload_locator.content_digest, field_name=f"{label}.att_target.pay_digest")
    resv, exe = chain_record(ctx, att_proof, "reservation_locator", AuthorizationReservationRecord, label=_SLOT), chain_record(ctx, att_proof, "execution_locator", ExecutionReceipt, label=_SLOT)
    times = (mvr_ts_us, _ts_us(pay.finalized_at_utc, field_name="pay.final"), _ts_us(att_auth["issued_at_utc"], field_name="att.auth"),
             _ts_us(resv["reserved_at_utc"], field_name="att.resv"), _ts_us(att.attested_at_utc, field_name="att.ts"), _ts_us(exe["executed_at_utc"], field_name="att.exe"))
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
    expected_inputs = sort_artifact_locators((
        manifest.migration_run_context_locator, manifest.locator(), mvr.locator(), pay.locator(), att.locator(),
        g4.readiness_attestation_effect_proof_locator, manifest.live_certification_head_locator,
        manifest.slot_locator("live_certification_certificate"), release.locator(), g4.gate4_freshness_profile_locator),
        field_name=f"{label}.expected_resolved_input_locator_set")
    if [canonicalize_jcs(loc.to_dict()) for loc in g4.resolved_input_locator_set] != [canonicalize_jcs(loc.to_dict()) for loc in expected_inputs]:
        raise ClosedValidationError(f"{label}.resolved_input_locator_set: must match verified Gate-4 input locators")


def verify_manifest_deployment_config_slot(
    ctx: Any, manifest: MigrationManifest, *, expected_repo: str, expected_commit_sha: str, label: str,
) -> tuple[ArtifactLocator, DeploymentConfigExecutionResult]:
    """Verify manifest slot-8 `deployment_config_effect_proof` and its `DeploymentConfigExecutionResult`."""
    dep_proof_loc, wi_proof_loc = manifest.slot_locator("deployment_config_effect_proof"), manifest.slot_locator("workload_identity_effect_proof")
    dep_ep = ctx.load_dict(dep_proof_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=f"{label}.deployment_config_effect_proof")
    dep_res_loc = ArtifactLocator.from_dict(dep_ep["action_result_locator"], expected_type=DeploymentConfigExecutionResult.SCHEMA)
    dep_res = ctx.model(dep_res_loc, DeploymentConfigExecutionResult, label=f"{label}.deployment_config_result")
    same_locator(dep_res.locator(), dep_res_loc, field_name=f"{label}.deployment_config_result.locator")
    ctx.require_signer(dep_res, "deployment_verifier", label=f"{label}.deployment_config_result")
    dep_proof, dep_auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=dep_proof_loc, expected_action="deployment_config_apply",
        expected_dag_slot="deployment_config_effect_proof", expected_result_schema=DeploymentConfigExecutionResult.SCHEMA,
        expected_result_locator=dep_res_loc,
        subject_validator=lambda subj: validate_deployment_subject(DeploymentTarget.from_dict(subj), dep_res, require_signed=ctx.require_signed),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, expected_key_ids=ctx.effect_keys(_DEPLOYMENT_EFFECT_ROLES),
        required_predecessor_types=(EffectProof.SCHEMA,), allow_unpinned=ctx.allow_unpinned,
        max_verified_at_utc_us=_ts_us(manifest.generated_at_utc, field_name=f"{label}.manifest.generated_at_utc"))
    same_locator(dict_locator(dep_auth, "migration_run_context_locator", "smart_ads/migration_run_context/v1", label=f"{label}.dep_auth"),
                 manifest.migration_run_context_locator, field_name=f"{label}.dep_auth.migration_run_context_locator")
    require_exact_predecessors(dep_auth, (wi_proof_loc,), label=f"{label}.deployment_config_effect_proof.authorization")
    same_locator(DeploymentTarget.from_dict(dep_auth["subject"]).workload_identity_effect_proof_locator, wi_proof_loc,
                 field_name=f"{label}.deployment_target.workload_identity_effect_proof_locator")
    if _ts_us(dep_res.verified_at_utc, field_name=f"{label}.dep_res.verified_at_utc") > _ts_us(dep_proof["verified_at_utc"], field_name=f"{label}.dep_proof.verified_at_utc"):
        raise ClosedValidationError(f"{label}.deployment_config_result.verified_at_utc: must not be after deployment_config_effect_proof.verified_at_utc")
    same_locator(dep_res.migration_run_context_locator, manifest.migration_run_context_locator,
                 field_name=f"{label}.deployment_config_result.migration_run_context_locator")
    require_equal(dep_res.consumer_repository, expected_repo, field_name=f"{label}.deployment_config_result.consumer_repository")
    require_equal(dep_res.consumer_commit_sha, expected_commit_sha, field_name=f"{label}.deployment_config_result.consumer_commit_sha")
    require_equal(dep_res.verification_status, DEPLOYMENT_RESULT_VERIFIED_STATUS, field_name=f"{label}.deployment_config_result.verification_status")
    return dep_res_loc, dep_res


def verify_s16_readback_evidence(
    ctx: Any, cut: Any, ff: ConsumerFeatureFlagContract, cut_rb: ConsumerDeploymentReadback,
    final_rb: ConsumerDeploymentReadback | None = None, *, label: str,
) -> None:
    """Resolve `/ibvi-ads` delegation, conductor bytes, algorithm identities & replay digests for S16 readbacks."""
    dc = ctx.model(cut.ibvi_ads_delegation_contract_locator, IbviAdsDelegationContract, label=f"{label}.delegation_contract")
    same_locator(dc.locator(), cut.ibvi_ads_delegation_contract_locator, field_name=f"{label}.delegation_contract.locator")
    ctx.require_signer(dc, "consumer_routing_verifier", label=f"{label}.delegation_contract")
    same_locator(dc.migration_run_context_locator, cut.migration_run_context_locator, field_name=f"{label}.delegation_contract.migration_run_context_locator")
    require_equal(dc.consumer_repository, cut.consumer_repository, field_name=f"{label}.delegation_contract.consumer_repository")
    require_equal(dc.consumer_commit_sha, cut.consumer_commit_sha, field_name=f"{label}.delegation_contract.consumer_commit_sha")
    require_equal(dc.delegated_route, cut.routing_target, field_name=f"{label}.delegation_contract.delegated_route")
    cond_prov = ctx.model(dc.host_conductor_git_provenance_locator, GitArtifactProvenance, label=f"{label}.host_conductor_git_provenance")
    require_equal(cond_prov.repository, cut.consumer_repository, field_name=f"{label}.host_conductor_git_provenance.repository")
    require_equal(cond_prov.commit_sha, cut.consumer_commit_sha, field_name=f"{label}.host_conductor_git_provenance.commit_sha")
    verify_git_provenance_against_bytes(cond_prov, ctx.store.get_bytes(f"cell-object:{cond_prov.file_content_sha256}"))
    _verify_algorithm_with_sig(
        ff.routing_verifier_identity, expected_schema_id=ConsumerFeatureFlagContract.SCHEMA,
        store=ctx.store, signature_verifier=ctx.verifier, require_signed=ctx.require_signed, label=f"{label}.routing_verifier_identity")
    rbs = (("cutover_readback", cut_rb),) + (() if final_rb is None else ((label, final_rb),))
    for rb_lbl, rb_obj in rbs:
        _verify_algorithm_with_sig(
            rb_obj.capture_tool_identity, expected_schema_id=ConsumerDeploymentReadback.SCHEMA,
            store=ctx.store, signature_verifier=ctx.verifier, require_signed=ctx.require_signed, label=f"{rb_lbl}.capture_tool_identity")
        adp_b, flg_b = ctx.store.get_bytes(rb_obj.live_adapter_object_ref), ctx.store.get_bytes(rb_obj.live_feature_flag_object_ref)
        _verify_consumer_git_artifact(
            rb_obj.live_adapter_artifact, adp_b, expected_commit_sha=cut.consumer_commit_sha,
            store=ctx.store, signature_verifier=ctx.verifier, require_signed=ctx.require_signed, label=f"{rb_lbl}.live_adapter")
        _verify_consumer_git_artifact(
            rb_obj.live_feature_flag_artifact, flg_b, expected_commit_sha=cut.consumer_commit_sha,
            store=ctx.store, signature_verifier=ctx.verifier, require_signed=ctx.require_signed, label=f"{rb_lbl}.live_feature_flag")
        require_equal(rb_obj.feature_flag_contract_digest, ff.locator().content_digest, field_name=f"{rb_lbl}.feature_flag_contract_digest")
        require_equal(rb_obj.ibvi_ads_delegation_contract_digest, dc.locator().content_digest, field_name=f"{rb_lbl}.ibvi_ads_delegation_contract_digest")
        require_equal(rb_obj.capture_replay_digest, _recompute_readback_replay_digest(rb_obj), field_name=f"{rb_lbl}.capture_replay_digest")


def _check_cutover_readback_clock(ctx: Any, cut_rb: ConsumerDeploymentReadback, pre_clk: BoundClock) -> None:
    rb_clk = authenticate_bound_clock(ctx, cut_rb.clock_attestation_locator, cut_rb.captured_at_utc, label="cutover_readback")
    if rb_clk.uncertainty_ms > GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS:
        raise ClosedValidationError("cutover_readback.clock_attestation: uncertainty exceeds Gate-4 maximum")
    issued_us, max_age_us = _ts_us(rb_clk.clock.issued_at_utc, field_name="cutover_readback.clock.issued_at_utc"), GATE4_MAXIMUM_AGE_SECONDS * 1_000_000
    if (rb_clk.upper_us - issued_us) > max_age_us or (rb_clk.upper_us - rb_clk.timestamp_us) > max_age_us:
        raise ClosedValidationError("cutover_readback: capture age exceeds max_capture_age_seconds")
    if rb_clk.timestamp_us > pre_clk.upper_us or rb_clk.lower_us > pre_clk.upper_us or issued_us > pre_clk.upper_us:
        raise ClosedValidationError("cutover_readback: future readback or clock relative to pre_io clock")
    if (pre_clk.upper_us - rb_clk.timestamp_us) > max_age_us or (pre_clk.upper_us - issued_us) > max_age_us:
        raise ClosedValidationError("cutover_readback: stale readback relative to pre_io clock")


def check_s16_readback_parity(
    rb_obj: ConsumerDeploymentReadback, cut: Any, ff: ConsumerFeatureFlagContract,
    dep_res_loc: ArtifactLocator, dep_res: DeploymentConfigExecutionResult, *, label: str,
) -> None:
    """Assert exact parity of `rb_obj` against `cut`, `ff`, and verified slot-8 `dep_res`."""
    parity = (
        ("migration_run_context_locator", cut.migration_run_context_locator), ("consumer_repository", cut.consumer_repository),
        ("consumer_commit_sha", cut.consumer_commit_sha), ("feature_flag_contract_locator", cut.consumer_feature_flag_contract_locator),
        ("ibvi_ads_delegation_contract_locator", cut.ibvi_ads_delegation_contract_locator), ("deployment_config_result_locator", dep_res_loc),
        ("deployed_release_id", dep_res.deployed_release_id), ("runtime_binary_sha256", dep_res.runtime_binary_sha256),
        ("live_flag_key", cut.flag_key), ("live_enabled_smart_ads_route", cut.routing_target), ("live_default_enabled", False),
    )
    for name, exp in parity:
        require_equal(getattr(rb_obj, name), exp, field_name=f"{label}.{name}")
    for rb_f, ff_f in (("live_disabled_legacy_route", "disabled_legacy_route"), ("live_adapter_artifact", "adapter_git_artifact"), ("live_feature_flag_artifact", "feature_flag_git_artifact")):
        require_equal(getattr(rb_obj, rb_f), getattr(ff, ff_f), field_name=f"{label}.{rb_f}")


def verify_s16_cutover_readback(
    ctx: Any, cut: Any, manifest: MigrationManifest, pre_clk: BoundClock, *, label: str,
) -> tuple[ConsumerDeploymentReadback, ConsumerFeatureFlagContract, ArtifactLocator, DeploymentConfigExecutionResult]:
    """Verify `cut.consumer_deployment_readback_locator`, feature-flag & delegation contracts, and slot-8 deployment."""
    cut_rb = ctx.model(cut.consumer_deployment_readback_locator, ConsumerDeploymentReadback, label="cutover_readback")
    same_locator(cut_rb.locator(), cut.consumer_deployment_readback_locator, field_name="cutover_readback.locator")
    ctx.require_signer(cut_rb, "hermes_deployment_surface_verifier", label="cutover_readback")
    _check_cutover_readback_clock(ctx, cut_rb, pre_clk)
    ff = ctx.model(cut.consumer_feature_flag_contract_locator, ConsumerFeatureFlagContract, label=f"{label}.feature_flag_contract")
    same_locator(ff.locator(), cut.consumer_feature_flag_contract_locator, field_name=f"{label}.feature_flag_contract.locator")
    ctx.require_signer(ff, "consumer_routing_verifier", label=f"{label}.feature_flag_contract")
    for ff_name, exp in (
        ("migration_run_context_locator", cut.migration_run_context_locator), ("consumer_repository", cut.consumer_repository),
        ("consumer_commit_sha", cut.consumer_commit_sha), ("ibvi_ads_delegation_contract_locator", cut.ibvi_ads_delegation_contract_locator),
        ("flag_key", cut.flag_key), ("enabled_smart_ads_route", cut.routing_target), ("default_enabled", False),
    ):
        require_equal(getattr(ff, ff_name), exp, field_name=f"{label}.feature_flag_contract.{ff_name}")
    dep_res_loc, dep_res = verify_manifest_deployment_config_slot(ctx, manifest, expected_repo=cut.consumer_repository, expected_commit_sha=cut.consumer_commit_sha, label=label)
    cs = manifest.tripartite_target.consumer_side
    require_equal(ff.adapter_git_artifact, cs.adapter_git_artifact, field_name=f"{label}.tripartite_consumer.adapter_git_artifact")
    require_equal(ff.feature_flag_git_artifact, cs.feature_flag_git_artifact, field_name=f"{label}.tripartite_consumer.feature_flag_git_artifact")
    exp_cons_dig = compute_consumer_contract_digest(adapter_git_artifact=cs.adapter_git_artifact, feature_flag_git_artifact=cs.feature_flag_git_artifact, resolved_feature_flag_contract_envelope=ctx.store.get_json_artifact(cs.feature_flag_contract_locator), resolved_delegation_contract_envelope=ctx.store.get_json_artifact(cs.ibvi_ads_delegation_contract_locator))
    require_equal(cs.consumer_contract_digest, exp_cons_dig, field_name=f"{label}.tripartite_consumer.consumer_contract_digest")
    check_s16_readback_parity(cut_rb, cut, ff, dep_res_loc, dep_res, label="cutover_readback")
    verify_s16_readback_evidence(ctx, cut, ff, cut_rb, None, label=label)
    return cut_rb, ff, dep_res_loc, dep_res


__all__ = [
    "VerifiedReadinessAttestation", "chain_record", "check_s16_readback_parity", "manifest_role_subset", "outer_clock_bounds",
    "verify_gate4_readiness_predecessors", "verify_manifest_deployment_config_slot",
    "verify_readiness_attestation", "verify_readiness_attestation_in_context", "verify_s16_cutover_readback", "verify_s16_readback_evidence",
]
