"""Operational-read proof set and shadow acceptance record verifiers (ADR-0001 §§11.1, 12.3, 12.5; Subprojeto 13).

Both verifiers recompute the five daily and four weekly acceptance chains independently (never trusting the
asserted unions), derive the canonical nine-token operational-read union, and require exact equality with the
P1 envelopes. The shadow acceptance record additionally re-verifies the shadow-mode activation effect chain and,
when supplied, the byte-identical continuity of the re-resolved `live_certification_head/v1` (ADR §11.1).
Every rejection raises ``ClosedValidationError``.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import json
from typing import Any, Final, TypeVar

from smart_ads.application.predecessor_validators import _load_verified_p1_dict, _ts_us
from smart_ads.application.shadow_acceptance_verification import (
    VerifiedAcceptanceChain,
    VerifiedShadowModeActivation,
    _check_resolved_state,
    _Loader,
    _make_loader,
    _require_bool,
    _require_equal,
    _verify_clocks,
    verify_daily_acceptance_chain,
    verify_shadow_mode_activation_result,
    verify_weekly_acceptance_chain,
)
from smart_ads.contracts.activation_reconciliation import require_utc_micros
from smart_ads.contracts.effects import EffectProof, _typed_locator, sort_artifact_locators
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.operational_evidence import OperationalReadEvidence
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.shadow_proof_set import (
    LIVE_CERTIFICATION_HEAD_SCHEMA,
    OperationalReadProofSet,
    ShadowAcceptanceRecord,
    ShadowModeActivationResult,
)
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_E = TypeVar("_E")
_PS: Final[str] = "operational_read_proof_set"
_REC: Final[str] = "shadow_acceptance_record"
_RESOLVED: Final[str] = "resolved_live_certification"
_HEAD_INPUT: Final[str] = "current_live_certification_head"
_HEAD_IDENTITY: Final[tuple[str, ...]] = (
    "live_certification_head_locator", "live_certification_head_epoch", "certified_fingerprint_digest",
)


@dataclass(frozen=True, slots=True)
class VerifiedOperationalReadProofSet:
    """Resolved proof set whose unions equal the independently recomputed 5 daily + 4 weekly token chains."""
    proof_set: OperationalReadProofSet
    proof_set_locator: ArtifactLocator
    daily_chain: VerifiedAcceptanceChain
    weekly_chain: VerifiedAcceptanceChain
    operational_read_evidence_locators: tuple[ArtifactLocator, ...]
    operational_read_effect_proof_locators: tuple[ArtifactLocator, ...]
    live_certification_semantics_verified: bool
    clock_lower_us: int | None
    clock_upper_us: int | None


@dataclass(frozen=True, slots=True)
class VerifiedShadowAcceptanceRecord:
    """Resolved shadow acceptance record bound to its activation, proof set, chains and acceptance head."""
    record: ShadowAcceptanceRecord
    record_locator: ArtifactLocator
    activation: VerifiedShadowModeActivation
    proof_set: VerifiedOperationalReadProofSet
    live_certification_semantics_verified: bool
    head_continuity_verified: bool
    clock_lower_us: int | None
    clock_upper_us: int | None


@dataclass(frozen=True, slots=True)
class _ProofSetRequest:
    proof_set_locator: object
    daily_token_locators: object
    weekly_token_locators: object
    excluded_parity_locator: object
    expected_legacy_seam_release_locator: object
    shadow_window_start_utc: object
    shadow_window_end_utc: object
    expected_operator_key_ids: object
    expected_certificate_locator: ArtifactLocator | None


def _key(locator: ArtifactLocator) -> bytes:
    return canonicalize_jcs(locator.to_dict())


def _list_bytes(locators: Iterable[ArtifactLocator]) -> bytes:
    return canonicalize_jcs([loc.to_dict() for loc in locators])


def _set_digest(locators: Iterable[ArtifactLocator]) -> str:
    return jcs_sha256([loc.to_dict() for loc in locators])


def _checked_locator(value: object, *, field_name: str, expected_type: str) -> ArtifactLocator:
    try:
        return _typed_locator(value, field_name=field_name, expected_type=expected_type)
    except ClosedValidationError as exc:
        message = str(exc)
        raise ClosedValidationError(message if message.startswith(field_name) else f"{field_name}: {message}") from None


def _load_envelope(loader: _Loader, locator: object, cls: type[_E], *, label: str) -> tuple[_E, ArtifactLocator]:
    schema: str = cls.SCHEMA  # type: ignore[attr-defined]
    checked = _checked_locator(locator, field_name=f"{label}_locator", expected_type=schema)
    raw = _load_verified_p1_dict(
        loader.store, checked, expected_schema=schema, core_keys=cls.CORE_KEYS,  # type: ignore[attr-defined]
        signature_verifier=loader.verifier, require_signed=loader.require_signed, label=label,
    )
    parsed = cls.from_dict(raw, require_signed=loader.require_signed)  # type: ignore[attr-defined]
    if canonicalize_jcs(parsed.to_dict()) != canonicalize_jcs(raw):
        raise ClosedValidationError(f"{label}: parsed canonical bytes diverged")
    return parsed, checked


def _require_not_after_clock(instant_us: int, bounds: tuple[int | None, int | None], *, field_name: str) -> None:
    upper_us = bounds[1]
    if upper_us is not None and instant_us > upper_us:
        raise ClosedValidationError(f"{field_name}: later than the authenticated clock upper bound")


def _check_resolved(
    resolved: object, *, required: bool, head: ArtifactLocator, fingerprint: str, not_before_us: int, anchor: str,
) -> ResolvedLiveCertificationState | None:
    return _check_resolved_state(
        resolved, required=required, expect={"head_locator": head, "certified_fingerprint_digest": fingerprint},
        not_before_us=not_before_us, anchor=anchor,
    )


def _certificate_for_chains(
    resolved: ResolvedLiveCertificationState | None, expected: ArtifactLocator | None,
) -> ArtifactLocator | None:
    if resolved is None:
        return expected
    if expected is not None:
        _require_equal(resolved.certificate_locator, expected, field_name=f"{_RESOLVED}.certificate_locator")
    return resolved.certificate_locator


def _run_chains(
    loader: _Loader, ps: OperationalReadProofSet, req: _ProofSetRequest, cert_loc: ArtifactLocator | None,
    require_cert: bool, resolved: ResolvedLiveCertificationState | None,
) -> tuple[VerifiedAcceptanceChain, VerifiedAcceptanceChain]:
    common: dict[str, Any] = {
        "store": loader.store, "acceptance_profile_locator": ps.acceptance_profile_locator,
        "expected_certificate_locator": cert_loc, "require_live_certification_state": require_cert,
        "resolved_live_certification": resolved,
        "shadow_window_start_utc": req.shadow_window_start_utc, "shadow_window_end_utc": req.shadow_window_end_utc,
        "expected_operator_key_ids": req.expected_operator_key_ids, "signature_verifier": loader.verifier,
        "require_signed": loader.require_signed,
    }
    daily = verify_daily_acceptance_chain(
        token_locators=req.daily_token_locators, excluded_parity_locator=req.excluded_parity_locator,
        expected_legacy_seam_release_locator=req.expected_legacy_seam_release_locator, **common,
    )
    weekly = verify_weekly_acceptance_chain(token_locators=req.weekly_token_locators, **common)
    return daily, weekly


def _verify_chain_identity(
    ps: OperationalReadProofSet, daily: VerifiedAcceptanceChain, weekly: VerifiedAcceptanceChain,
) -> None:
    for name in ("profile", "calendar"):
        observed = canonicalize_jcs(getattr(weekly, name).to_dict())
        if observed != canonicalize_jcs(getattr(daily, name).to_dict()):
            raise ClosedValidationError(f"weekly_acceptance_chain.{name}: differs from daily_acceptance_chain.{name}")
    _require_equal(
        ps.migration_run_context_locator, daily.profile.migration_run_context_locator,
        field_name=f"{_PS}.migration_run_context_locator",
    )
    for chain in (daily, weekly):
        for name, observed in (
            ("live_certification_head_locator", chain.head_locator), ("live_certification_head_epoch", chain.head_epoch),
            ("certified_fingerprint_digest", chain.certified_fingerprint_digest),
        ):
            _require_equal(getattr(ps, name), observed, field_name=f"{_PS}.{name}")


def _union(values: Iterable[ArtifactLocator], *, expected_type: str, field: str) -> tuple[ArtifactLocator, ...]:
    merged = {_key(loc): loc for loc in values}
    return sort_artifact_locators(merged.values(), expected_type=expected_type, allow_empty=False, field_name=field)


def _verify_union(
    ps: OperationalReadProofSet, daily: VerifiedAcceptanceChain, weekly: VerifiedAcceptanceChain,
) -> tuple[tuple[ArtifactLocator, ...], tuple[ArtifactLocator, ...]]:
    evidence = _union(
        (*daily.operational_read_evidence_locators, *weekly.operational_read_evidence_locators),
        expected_type=OperationalReadEvidence.SCHEMA, field="derived.operational_read_evidence_locators",
    )
    proofs = _union(
        (*daily.operational_read_effect_proof_locators, *weekly.operational_read_effect_proof_locators),
        expected_type=EffectProof.SCHEMA, field="derived.operational_read_effect_proof_locators",
    )
    checks = (
        ("operational_read_evidence_locators", _list_bytes(ps.operational_read_evidence_locators), _list_bytes(evidence)),
        ("operational_read_evidence_set_digest", ps.operational_read_evidence_set_digest, _set_digest(evidence)),
        ("operational_read_effect_proof_locators", _list_bytes(ps.operational_read_effect_proof_locators), _list_bytes(proofs)),
        ("operational_read_effect_proof_set_digest", ps.operational_read_effect_proof_set_digest, _set_digest(proofs)),
    )
    for name, asserted, derived in checks:
        if asserted != derived:
            raise ClosedValidationError(f"{_PS}.{name}: does not equal the canonical 9-token union")
    return evidence, proofs


def _require_within_profile(instant_us: int, chain: VerifiedAcceptanceChain, *, field_name: str) -> None:
    if instant_us > _ts_us(chain.profile.valid_until_utc, field_name="acceptance_profile.valid_until_utc"):
        raise ClosedValidationError(f"{field_name}: later than acceptance_profile.valid_until_utc")


def _verify_assembly_time(
    ps: OperationalReadProofSet, chains: tuple[VerifiedAcceptanceChain, ...], bounds: tuple[int | None, int | None],
) -> int:
    field = f"{_PS}.assembled_at_utc"
    assembled = require_utc_micros(ps.assembled_at_utc, field_name=field)
    decided = [
        require_utc_micros(token.decided_at_utc, field_name=f"{field}.decided_at_utc")
        for chain in chains for token in chain.tokens
    ]
    if assembled < max(decided):
        raise ClosedValidationError(f"{field}: precedes the last acceptance decision")
    _require_within_profile(assembled, chains[0], field_name=field)
    _require_not_after_clock(assembled, bounds, field_name=field)
    return assembled


def _proof_set_core(
    loader: _Loader, req: _ProofSetRequest, resolved: object, require_cert: bool,
    bounds: tuple[int | None, int | None],
) -> VerifiedOperationalReadProofSet:
    ps, ps_loc = _load_envelope(loader, req.proof_set_locator, OperationalReadProofSet, label=_PS)
    assembled = require_utc_micros(ps.assembled_at_utc, field_name=f"{_PS}.assembled_at_utc")
    checked = _check_resolved(
        resolved, required=require_cert, head=ps.live_certification_head_locator,
        fingerprint=ps.certified_fingerprint_digest, not_before_us=assembled, anchor=f"{_PS}.assembled_at_utc",
    )
    cert_loc = _certificate_for_chains(checked, req.expected_certificate_locator)
    daily, weekly = _run_chains(loader, ps, req, cert_loc, require_cert, checked)
    _verify_chain_identity(ps, daily, weekly)
    evidence, proofs = _verify_union(ps, daily, weekly)
    _verify_assembly_time(ps, (daily, weekly), bounds)
    semantics = checked is not None and daily.live_certification_semantics_verified and weekly.live_certification_semantics_verified
    return VerifiedOperationalReadProofSet(ps, ps_loc, daily, weekly, evidence, proofs, semantics, *bounds)


def verify_operational_read_proof_set(
    *,
    store: CellObjectStorePort,
    proof_set_locator: ArtifactLocator,
    daily_token_locators: Sequence[ArtifactLocator],
    weekly_token_locators: Sequence[ArtifactLocator],
    clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None,
    resolved_live_certification: ResolvedLiveCertificationState | None = None,
    require_live_certification_state: bool = True,
    excluded_parity_locator: ArtifactLocator | None = None,
    expected_legacy_seam_release_locator: ArtifactLocator | None = None,
    shadow_window_start_utc: str | None = None,
    shadow_window_end_utc: str | None = None,
    expected_operator_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
) -> VerifiedOperationalReadProofSet:
    """Verify an `operational_read_proof_set/v1` against both independently recomputed acceptance chains."""
    loader = _make_loader(store, signature_verifier, require_signed)
    require_cert = _require_bool(require_live_certification_state, field_name="require_live_certification_state")
    bounds = _verify_clocks(clock, previous_clock, loader=loader)
    req = _ProofSetRequest(
        proof_set_locator, daily_token_locators, weekly_token_locators, excluded_parity_locator,
        expected_legacy_seam_release_locator, shadow_window_start_utc, shadow_window_end_utc,
        expected_operator_key_ids, None,
    )
    return _proof_set_core(loader, req, resolved_live_certification, require_cert, bounds)


def _check_head_inputs(raw_bytes: object, raw_locator: object, *, required: bool) -> tuple[bytes, ArtifactLocator] | None:
    if raw_bytes is None and raw_locator is None:
        if required:
            raise ClosedValidationError(
                f"{_HEAD_INPUT}_bytes/_locator: required when require_live_certification_state=True "
                "(pass allow_unverified_head_continuity=True to opt out)"
            )
        return None
    if raw_bytes is None or raw_locator is None:
        raise ClosedValidationError(f"{_HEAD_INPUT}: bytes and locator must be supplied together")
    if type(raw_bytes) is not bytes:
        raise ClosedValidationError(f"{_HEAD_INPUT}_bytes: expected bytes, got {type(raw_bytes).__name__}")
    locator = _checked_locator(raw_locator, field_name=f"{_HEAD_INPUT}_locator", expected_type=LIVE_CERTIFICATION_HEAD_SCHEMA)
    if _key(ArtifactLocator.for_canonical_bytes(LIVE_CERTIFICATION_HEAD_SCHEMA, raw_bytes)) != _key(locator):
        raise ClosedValidationError(f"{_HEAD_INPUT}_bytes: SHA-256 does not match locator content_digest")
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ClosedValidationError(f"{_HEAD_INPUT}_bytes: not a UTF-8 JSON document: {exc}") from None
    if type(parsed) is not dict or parsed.get("$schema") != LIVE_CERTIFICATION_HEAD_SCHEMA:
        raise ClosedValidationError(f"{_HEAD_INPUT}_bytes: expected a JSON object with $schema {LIVE_CERTIFICATION_HEAD_SCHEMA!r}")
    return raw_bytes, locator


def _verify_head_continuity(
    store: CellObjectStorePort, bound_head: ArtifactLocator, current: tuple[bytes, ArtifactLocator] | None,
    resolved: ResolvedLiveCertificationState | None,
) -> bool:
    if current is None:
        return False
    raw_bytes, locator = current
    if _key(locator) != _key(bound_head):
        raise ClosedValidationError(f"{_HEAD_INPUT}_locator: re-resolved head differs from the acceptance head")
    if resolved is not None and _key(locator) != _key(resolved.head_locator):
        raise ClosedValidationError(f"{_HEAD_INPUT}_locator: differs from {_RESOLVED}.head_locator")
    try:
        stored = store.get_bytes(bound_head.object_ref)
    except Exception as exc:
        raise ClosedValidationError(f"{_HEAD_INPUT}: stored acceptance head unreadable: {exc}") from exc
    if type(stored) is not bytes or stored != raw_bytes:
        raise ClosedValidationError(f"{_HEAD_INPUT}_bytes: not byte-identical to the stored acceptance head")
    return True


def _verify_record_activation(rec: ShadowAcceptanceRecord, a: ShadowModeActivationResult, accepted_us: int) -> None:
    _require_equal(
        rec.migration_run_context_locator, a.migration_run_context_locator,
        field_name=f"{_REC}.migration_run_context_locator",
    )
    for name in _HEAD_IDENTITY:
        _require_equal(getattr(rec, name), getattr(a, name), field_name=f"{_REC}.{name}")
    activated = require_utc_micros(a.activated_at_utc, field_name="shadow_mode_activation.activated_at_utc")
    expires = require_utc_micros(
        a.shadow_authorization_expires_at_utc, field_name="shadow_mode_activation.shadow_authorization_expires_at_utc",
    )
    if not activated <= accepted_us <= expires:
        raise ClosedValidationError(f"{_REC}.accepted_at_utc: outside the shadow authorization period")


def _verify_record_proof_set(rec: ShadowAcceptanceRecord, verified: VerifiedOperationalReadProofSet, accepted_us: int) -> None:
    ps = verified.proof_set
    pairs: tuple[tuple[str, object, object], ...] = (
        ("operational_read_proof_set_locator", rec.operational_read_proof_set_locator, verified.proof_set_locator),
        ("migration_run_context_locator", rec.migration_run_context_locator, ps.migration_run_context_locator),
        ("acceptance_profile_locator", rec.acceptance_profile_locator, ps.acceptance_profile_locator),
        ("business_calendar_locator", rec.business_calendar_locator, verified.daily_chain.profile.business_calendar_locator),
        *((name, getattr(rec, name), getattr(ps, name)) for name in _HEAD_IDENTITY),
        ("operational_read_evidence_set_digest", rec.operational_read_evidence_set_digest, ps.operational_read_evidence_set_digest),
        ("operational_read_evidence_set_digest", rec.operational_read_evidence_set_digest,
         _set_digest(verified.operational_read_evidence_locators)),
        ("operational_read_effect_proof_set_digest", rec.operational_read_effect_proof_set_digest,
         ps.operational_read_effect_proof_set_digest),
        ("operational_read_effect_proof_set_digest", rec.operational_read_effect_proof_set_digest,
         _set_digest(verified.operational_read_effect_proof_locators)),
    )
    for name, observed, expected in pairs:
        _require_equal(observed, expected, field_name=f"{_REC}.{name}")
    if accepted_us < require_utc_micros(ps.assembled_at_utc, field_name=f"{_PS}.assembled_at_utc"):
        raise ClosedValidationError(f"{_REC}.accepted_at_utc: precedes {_PS}.assembled_at_utc")
    _require_within_profile(accepted_us, verified.daily_chain, field_name=f"{_REC}.accepted_at_utc")


def _record_request(
    rec: ShadowAcceptanceRecord, a: ShadowModeActivationResult, operator_key_ids: object,
) -> _ProofSetRequest:
    return _ProofSetRequest(
        rec.operational_read_proof_set_locator, rec.daily_token_locators, rec.weekly_token_locators,
        a.seam_parity_record_locator, a.legacy_seam_release_locator, a.activated_at_utc,
        a.shadow_authorization_expires_at_utc, operator_key_ids, a.live_certification_certificate_locator,
    )


def verify_shadow_acceptance_record(
    *,
    store: CellObjectStorePort,
    record_locator: ArtifactLocator,
    clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None,
    resolved_live_certification: ResolvedLiveCertificationState | None = None,
    require_live_certification_state: bool = True,
    current_live_certification_head_bytes: bytes | None = None,
    current_live_certification_head_locator: ArtifactLocator | None = None,
    expected_operator_key_ids: Mapping[str, str] | None = None,
    expected_effect_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
    allow_unpinned: bool = False,
    allow_unverified_head_continuity: bool = False,
) -> VerifiedShadowAcceptanceRecord:
    """Verify a `shadow_acceptance_record/v1`: activation, proof set, 5+4 chains, unions and head continuity.

    Re-resolved head bytes/locator are mandatory when live certification state is required, unless opted out.
    """
    loader = _make_loader(store, signature_verifier, require_signed)
    require_cert = _require_bool(require_live_certification_state, field_name="require_live_certification_state")
    skip_head = _require_bool(allow_unverified_head_continuity, field_name="allow_unverified_head_continuity")
    bounds = _verify_clocks(clock, previous_clock, loader=loader)
    head_input = _check_head_inputs(
        current_live_certification_head_bytes, current_live_certification_head_locator, required=require_cert and not skip_head,
    )
    rec, rec_loc = _load_envelope(loader, record_locator, ShadowAcceptanceRecord, label=_REC)
    accepted = require_utc_micros(rec.accepted_at_utc, field_name=f"{_REC}.accepted_at_utc")
    _require_not_after_clock(accepted, bounds, field_name=f"{_REC}.accepted_at_utc")
    activation = verify_shadow_mode_activation_result(
        store=loader.store, activation_locator=rec.shadow_mode_activation_result_locator,
        effect_proof_locator=rec.shadow_mode_effect_proof_locator, clock=clock, previous_clock=previous_clock,
        resolved_live_certification=resolved_live_certification, require_live_certification_state=require_cert,
        signature_verifier=loader.verifier, require_signed=loader.require_signed, expected_key_ids=expected_effect_key_ids,
        allow_unpinned=allow_unpinned,
    )
    _verify_record_activation(rec, activation.activation, accepted)
    req = _record_request(rec, activation.activation, expected_operator_key_ids)
    proof_set = _proof_set_core(loader, req, resolved_live_certification, require_cert, bounds)
    _verify_record_proof_set(rec, proof_set, accepted)
    checked = _check_resolved(
        resolved_live_certification, required=require_cert, head=rec.live_certification_head_locator,
        fingerprint=rec.certified_fingerprint_digest, not_before_us=accepted, anchor=f"{_REC}.accepted_at_utc",
    )
    continuity = _verify_head_continuity(loader.store, rec.live_certification_head_locator, head_input, checked)
    semantics = checked is not None and activation.live_certification_semantics_verified and proof_set.live_certification_semantics_verified
    return VerifiedShadowAcceptanceRecord(rec, rec_loc, activation, proof_set, semantics, continuity, *bounds)


__all__ = [
    "VerifiedOperationalReadProofSet", "VerifiedShadowAcceptanceRecord", "verify_operational_read_proof_set",
    "verify_shadow_acceptance_record",
]
