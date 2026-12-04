"""Store-backed readiness-attestation verifier (Subprojeto 15; ADR-0001 §§12.3, 12.6; Spec v3 §3.4).

`verify_readiness_attestation` authenticates the signed `readiness_attestation/v1` (``readiness_attestor``), its
`readiness_attestation_payload/v1` (``readiness_validator``) and the S13 non-PR4 `readiness_attestation_sign` effect
chain, independently re-runs `verify_manifest_validation_record` (and therefore the full 19-slot manifest), and binds
them: JCS-exact authorization predecessors (M10), attestation/proof/target locator parity (M9), exact digest parity
with the verifier-recomputed manifest identity and M3 digests, and one-way causal chronology (M9). The optional
caller ``clock`` (with ``previous_clock`` monotonicity) bounds every instant. Signed, pinned runs require the re-resolved
live certification (M-1) and the exact `S15_CERT_7B_ROLE_KEYS` pins (M-3). Rejections raise ``ClosedValidationError``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from smart_ads.application.gate3_verification import authenticate_clock_attestation, verify_clock_monotonicity
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _ts_us
from smart_ads.application.readiness_manifest_slots import (
    S15_MANIFEST_ROLE_KEYS, S15CheckContext, dict_locator, make_s15_check_context, require_exact_predecessors,
)
from smart_ads.application.readiness_manifest_verification import (
    ExpectedValidatorIdentity, ManifestReplayInputs, VerifiedManifestValidation, VerifiedMigrationManifest,
    require_resolved_live_certification, verify_manifest_validation_record,
)
from smart_ads.application.rollback_drill_checks import require_equal, same_locator
from smart_ads.contracts.effects import AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt
from smart_ads.contracts.effects import _typed_locator
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.readiness_attestation import ReadinessAttestation, ReadinessAttestationPayload, ReadinessAttestationTarget
from smart_ads.contracts.readiness_attestation import validate_readiness_attestation_subject
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping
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


__all__ = [
    "VerifiedReadinessAttestation", "chain_record", "manifest_role_subset", "outer_clock_bounds",
    "verify_readiness_attestation", "verify_readiness_attestation_in_context",
]
