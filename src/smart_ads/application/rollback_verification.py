"""Store-backed rollback drill verifiers (Subprojeto 14, Wave 3A; ADR-0001 §§12.3, 12.7).

`verify_rollback_toggle_result`, `verify_rollback_query_log` and `verify_rollback_test_receipt` resolve every
predecessor through the immutable cell object store (Layer-3 locator digest, P1 parse, Ed25519 via
`P1SignatureVerifierPort`), pin the 10 rollback signer roles, bind the S13 non-PR4 `rollback_toggle` effect
proof (exact predecessor locator identity, full toggle/execution/verification chronology), and recompute every
receipt statistic and ID-set digest. Every rejection raises ``ClosedValidationError``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Final

from smart_ads.application.consumer_verification import authenticate_s16_bound_clock
from smart_ads.application.gate3_verification import authenticate_clock_attestation, verify_clock_monotonicity
from smart_ads.application.non_pr4_effect_verification import verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _load_verified_p1_dict, _ts_us
from smart_ads.application.rollback_drill_checks import (
    BoundClock, US_PER_MS, DerivedQueryLogStats, RollbackCheckContext, VerifiedEventChain, VerifiedRollbackTarget,
    authenticate_bound_clock, effect_key_map_from_roles, make_rollback_check_context, require_equal, same_locator,
    verify_rollback_event_chain, verify_rollback_query_log_semantics, verify_rollback_target_bindings,
)
from smart_ads.contracts.effects import (
    AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, _typed_locator,
)
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent,
)
from smart_ads.contracts.rollback_execution import (
    RollbackQueryLog, RollbackTestReceipt, RollbackToggleResult, validate_rollback_target_subject,
)
from smart_ads.contracts.rollback_protocol import (
    ACTIVE_DISPATCH_MS, DISPATCH_RATE_RPS, GATEWAY_QUERY_COUNT, LEGACY_QUERY_COUNT, MAX_TRANSITION_DURATION_MS,
    SHADOW_ACCEPTANCE_RECORD_SCHEMA, RollbackPrestateRecord, RollbackTestProtocol,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_ACTION: Final[str] = "rollback_toggle"
_DAG_SLOT: Final[str] = "rollback_test_effect_proof"
_TR: Final[str] = "rollback_toggle_result"
_RC: Final[str] = "rollback_test_receipt"
_QL: Final[str] = "rollback_query_log"
_EP: Final[str] = "rollback_toggle_effect_proof"
_AUTH: Final[str] = "rollback_toggle_authorization"
# `rollback_target` subject locator -> schema; each must appear verbatim in `authorization.predecessor_locators`.
_SUBJECT_PREDECESSORS: Final[Mapping[str, str]] = MappingProxyType({
    "shadow_acceptance_locator": SHADOW_ACCEPTANCE_RECORD_SCHEMA,
    "rollback_test_protocol_locator": RollbackTestProtocol.SCHEMA,
    "rollback_prestate_locator": RollbackPrestateRecord.SCHEMA,
})
_REQUIRED_PREDECESSORS: Final[frozenset[str]] = frozenset(_SUBJECT_PREDECESSORS.values())
_EVENT_LOCATOR_NAMES: Final[tuple[str, ...]] = (
    "toggle_event_locator", "feature_flag_ack_locator", "rollback_drain_locator", "feature_flag_readback_locator",
)


# --- public results -------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class VerifiedRollbackToggleResult:
    """`rollback_toggle_result/v1` bound to its `rollback_toggle` effect proof, B1 target and event chain."""
    toggle_result: RollbackToggleResult
    toggle_result_locator: ArtifactLocator
    effect_proof_locator: ArtifactLocator
    authorization_locator: ArtifactLocator
    verified_target: VerifiedRollbackTarget
    role_key_ids_verified: bool
    clock_lower_us: int | None
    clock_upper_us: int | None


@dataclass(frozen=True, slots=True)
class VerifiedRollbackQueryLog:
    """`rollback_query_log/v1` with verifier-derived statistics and ID-set digests."""
    query_log: RollbackQueryLog
    query_log_locator: ArtifactLocator
    stats: DerivedQueryLogStats
    role_key_ids_verified: bool
    clock_lower_us: int | None
    clock_upper_us: int | None


@dataclass(frozen=True, slots=True)
class VerifiedRollbackTestReceipt:
    """`rollback_test_receipt/v1` whose every locator, digest and count was independently recomputed."""
    receipt: RollbackTestReceipt
    receipt_locator: ArtifactLocator
    toggle_result_verified: VerifiedRollbackToggleResult
    query_log_verified: VerifiedRollbackQueryLog
    role_key_ids_verified: bool
    clock_lower_us: int | None
    clock_upper_us: int | None


@dataclass(frozen=True, slots=True)
class _VerifiedEffect:
    """S13-verified `rollback_toggle` effect chain: authorization plus the instants every caller re-checks."""
    proof_locator: ArtifactLocator
    auth: Mapping[str, Any]
    auth_locator: ArtifactLocator
    reserved_at_utc: str
    executed_us: int
    verified_us: int


# --- shared helpers -------------------------------------------------------------------------
def _not_after(instant_us: int, bound_us: int | None, *, field_name: str, bound_name: str) -> None:
    if bound_us is not None and instant_us > bound_us:
        raise ClosedValidationError(f"{field_name}: later than {bound_name}")


def _verify_outer_clock(ctx: RollbackCheckContext, clock: object, previous_clock: object) -> tuple[int | None, int | None]:
    """Authenticate the caller's `ClockAttestation` (+ optional monotonic predecessor); mandatory when signed."""
    if clock is None:
        if ctx.require_signed:
            raise ClosedValidationError("clock: ClockAttestation required when require_signed=True")
        if previous_clock is not None:
            raise ClosedValidationError("previous_clock: requires clock")
        return None, None
    auth: dict[str, Any] = {"store": ctx.store, "signature_verifier": ctx.verifier, "require_signed": ctx.require_signed}
    current = authenticate_clock_attestation(clock, field_name="clock", **auth)
    if ctx.clock_key_id is not None and (current.integrity is None or current.integrity.key_id != ctx.clock_key_id):
        raise ClosedValidationError("clock.integrity.key_id: does not match expected_clock_key_id")
    if previous_clock is not None:
        verify_clock_monotonicity(authenticate_clock_attestation(previous_clock, field_name="previous_clock", **auth), current)
    return current.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)


def _load_dict(ctx: RollbackCheckContext, locator: ArtifactLocator, cls: type[Any], *, label: str) -> dict[str, Any]:
    """Exact-core-key P1 dict load: non-PR4 effect records cannot be parsed through the PR4 dataclasses."""
    return _load_verified_p1_dict(ctx.store, locator, expected_schema=cls.SCHEMA, core_keys=cls.CORE_KEYS,
                                  signature_verifier=ctx.verifier, require_signed=ctx.require_signed, label=label)


def _dict_loc(record: Mapping[str, Any], key: str, expected_type: str, *, label: str) -> ArtifactLocator:
    try:
        return ArtifactLocator.from_dict(record[key], expected_type=expected_type)
    except ClosedValidationError as exc:
        raise ClosedValidationError(f"{label}.{key}: {exc}") from None
    except (KeyError, TypeError, ValueError) as exc:
        raise ClosedValidationError(f"{label}.{key}: malformed locator: {exc!r}") from None


def _require_dict_signer(ctx: RollbackCheckContext, record: Mapping[str, Any], role: str, *, label: str) -> None:
    if ctx.role_key_ids is None:
        return
    raw = record.get("integrity")
    integrity = None if raw is None else P1Integrity.from_dict(raw, require_signed=False)
    if integrity is None or integrity.key_id != ctx.role_key_ids[role]:
        raise ClosedValidationError(f"{label}.integrity.key_id: does not match expected_role_key_ids[{role!r}]")


def _require_rollback_authorization(auth: Mapping[str, Any], *, label: str) -> Mapping[str, Any]:
    """`rollback_toggle` action/slot and exact JCS inclusion of every subject predecessor in `predecessor_locators`."""
    require_equal(auth["action"], _ACTION, field_name=f"{label}.action")
    require_equal(auth["dag_slot"], _DAG_SLOT, field_name=f"{label}.dag_slot")
    subject = require_mapping(auth["subject"], label=f"{label}.subject")
    raw = auth["predecessor_locators"]
    if type(raw) is not list:
        raise ClosedValidationError(f"{label}.predecessor_locators: expected JSON list")
    try:
        preds = {canonicalize_jcs(ArtifactLocator.from_dict(item).to_dict()) for item in raw}
    except (ClosedValidationError, KeyError, TypeError, ValueError) as exc:
        raise ClosedValidationError(f"{label}.predecessor_locators: malformed locator: {exc}") from None
    for key, schema in _SUBJECT_PREDECESSORS.items():
        if canonicalize_jcs(_dict_loc(subject, key, schema, label=f"{label}.subject").to_dict()) not in preds:
            raise ClosedValidationError(f"{label}.predecessor_locators: missing exact subject {key}")
    return subject


def _load_toggle_result(
    ctx: RollbackCheckContext, locator: object, *, field_name: str,
) -> tuple[RollbackToggleResult, ArtifactLocator]:
    """Typed load, `consumer_routing_verifier` pin and authenticated `completed_at_utc` clock."""
    res_loc = _typed_locator(locator, field_name=field_name, expected_type=RollbackToggleResult.SCHEMA)
    toggle_result = ctx.model(res_loc, RollbackToggleResult, label=_TR)
    ctx.require_signer(toggle_result, "consumer_routing_verifier", label=_TR)
    authenticate_s16_bound_clock(ctx, toggle_result.clock_attestation_locator, toggle_result.completed_at_utc, label=_TR)
    return toggle_result, res_loc


def _load_effect_and_timing(
    ctx: RollbackCheckContext, effect_proof_locator: object, result_loc: ArtifactLocator | None,
    toggle_result: RollbackToggleResult | None, upper_us: int | None, allow_unpinned: bool,
) -> _VerifiedEffect:
    """Run the exact S13 non-PR4 four-record verifier for `rollback_toggle` and extract the chain instants."""
    proof_loc = _typed_locator(effect_proof_locator, field_name="effect_proof_locator", expected_type=EffectProof.SCHEMA)
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=ctx.store, effect_proof_locator=proof_loc, expected_action=_ACTION, expected_dag_slot=_DAG_SLOT,
        expected_result_schema=RollbackToggleResult.SCHEMA, expected_result_locator=result_loc,
        subject_validator=lambda subj: validate_rollback_target_subject(subj, toggle_result),
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed,
        expected_key_ids=effect_key_map_from_roles(ctx.role_key_ids), required_predecessor_types=_REQUIRED_PREDECESSORS,
        allow_unpinned=allow_unpinned, max_verified_at_utc_us=upper_us,
    )
    reservation = _load_dict(ctx, _dict_loc(proof, "reservation_locator", AuthorizationReservationRecord.SCHEMA, label=_EP),
                             AuthorizationReservationRecord, label="rollback_toggle_reservation")
    execution = _load_dict(ctx, _dict_loc(proof, "execution_locator", ExecutionReceipt.SCHEMA, label=_EP),
                           ExecutionReceipt, label="rollback_toggle_execution")
    return _VerifiedEffect(
        proof_loc, auth, _dict_loc(proof, "authorization_locator", AuthorizationReceipt.SCHEMA, label=_EP),
        str(reservation["reserved_at_utc"]),
        _ts_us(execution["executed_at_utc"], field_name="rollback_toggle_execution.executed_at_utc"),
        _ts_us(proof["verified_at_utc"], field_name=f"{_EP}.verified_at_utc"),
    )


def _check_effect_times(
    target: VerifiedRollbackTarget, chain: VerifiedEventChain, effect: _VerifiedEffect | None,
    toggle_result: RollbackToggleResult | None, upper_us: int | None,
) -> None:
    """``toggle <= auth.valid_until``, ``toggle <= executed <= readback <= completed <= {valid_until, verified, upper}``."""
    toggle_us, readback_us = chain.toggle_ms * US_PER_MS, chain.readback_clock.timestamp_us
    if effect is not None:
        if toggle_us > _ts_us(effect.auth["valid_until_utc"], field_name=f"{_AUTH}.valid_until_utc"):
            raise ClosedValidationError(f"rollback_event_chain.toggle_epoch_ms: later than {_AUTH}.valid_until_utc")
        if not toggle_us <= effect.executed_us <= readback_us:
            raise ClosedValidationError(
                "rollback_toggle_execution.executed_at_utc: outside [toggle_epoch_ms, feature_flag_readback.readback_at_utc]")
    if toggle_result is None:
        return
    completed = _ts_us(toggle_result.completed_at_utc, field_name=f"{_TR}.completed_at_utc")
    valid_until = _ts_us(target.protocol.valid_until_utc, field_name="rollback_test_protocol.valid_until_utc")
    if not readback_us <= completed <= valid_until:
        raise ClosedValidationError(f"{_TR}.completed_at_utc: outside [readback_at_utc, protocol.valid_until_utc]")
    _not_after(completed, upper_us, field_name=f"{_TR}.completed_at_utc", bound_name="clock upper bound")
    if effect is not None and effect.verified_us < completed:
        raise ClosedValidationError(f"{_EP}.verified_at_utc: precedes {_TR}.completed_at_utc")


def _drill_ctx(ctx: RollbackCheckContext) -> RollbackCheckContext:
    if ctx.clock_key_id is not None and callable(getattr(ctx.verifier, "is_authenticated_historical_role_key", None)):
        return replace(ctx, clock_key_id=None)
    return ctx


def _check_drill_clocks(ctx: RollbackCheckContext, clocks: tuple[tuple[BoundClock, str], ...]) -> None:
    if ctx.clock_key_id is None:
        return
    hist = getattr(ctx.verifier, "is_authenticated_historical_role_key", None)
    for bound, label in clocks:
        integ = bound.clock.integrity
        if integ is None or (integ.key_id != ctx.clock_key_id and not (callable(hist) and hist(integ, "clock"))):
            raise ClosedValidationError(f"{label}.clock_attestation.integrity.key_id: does not match expected_clock_key_id")


def _verify_target_bindings(
    ctx: RollbackCheckContext, subject: Mapping[str, Any], *,
    toggle_result: RollbackToggleResult | None = None, receipt: RollbackTestReceipt | None = None,
) -> VerifiedRollbackTarget:
    target = verify_rollback_target_bindings(_drill_ctx(ctx), subject, toggle_result=toggle_result, receipt=receipt)
    _check_drill_clocks(ctx, (
        (target.prestate_clock, "rollback_target.rollback_prestate"),
        (target.flag_probe_clock, "rollback_target.rollback_prestate.flag_readback_probe"),
        (target.health_probe_clock, "rollback_target.rollback_prestate.fallback_health_probe"),
    ))
    return target


def _verify_query_log_semantics(
    ctx: RollbackCheckContext, target: VerifiedRollbackTarget, chain: VerifiedEventChain, *, query_log_locator: ArtifactLocator,
) -> DerivedQueryLogStats:
    stats = verify_rollback_query_log_semantics(_drill_ctx(ctx), target, chain, query_log_locator=query_log_locator)
    _check_drill_clocks(ctx, ((stats.log_clock, _QL),))
    return stats


def _verify_chain(
    ctx: RollbackCheckContext, target: VerifiedRollbackTarget, event_locs: tuple[ArtifactLocator, ...],
    auth_loc: ArtifactLocator, auth: Mapping[str, Any], reserved_at_utc: str,
) -> VerifiedEventChain:
    chain = verify_rollback_event_chain(
        _drill_ctx(ctx), target, toggle_event_locator=event_locs[0], feature_flag_ack_locator=event_locs[1],
        rollback_drain_locator=event_locs[2], feature_flag_readback_locator=event_locs[3], authorization_locator=auth_loc,
        authorization_issued_at_utc=auth["issued_at_utc"], reservation_reserved_at_utc=reserved_at_utc,
    )
    _check_drill_clocks(ctx, (
        (chain.toggle_clock, "rollback_event_chain.toggle_event"),
        (chain.ack_clock, "rollback_event_chain.feature_flag_ack"),
        (chain.drain_clock, "rollback_event_chain.rollback_drain"),
        (chain.readback_clock, "rollback_event_chain.feature_flag_readback"),
    ))
    return chain


# --- rollback toggle result -----------------------------------------------------------------
def _toggle_core(
    ctx: RollbackCheckContext, toggle_result_locator: object, effect_proof_locator: object,
    bounds: tuple[int | None, int | None], allow_unpinned: bool,
) -> tuple[VerifiedRollbackToggleResult, VerifiedEventChain]:
    toggle_result, res_loc = _load_toggle_result(ctx, toggle_result_locator, field_name="toggle_result_locator")
    effect = _load_effect_and_timing(ctx, effect_proof_locator, res_loc, toggle_result, bounds[1], allow_unpinned)
    subject = _require_rollback_authorization(effect.auth, label=_AUTH)
    target = _verify_target_bindings(ctx, subject, toggle_result=toggle_result)
    event_locs = tuple(getattr(toggle_result, name) for name in _EVENT_LOCATOR_NAMES)
    chain = _verify_chain(ctx, target, event_locs, effect.auth_locator, effect.auth, effect.reserved_at_utc)
    _check_effect_times(target, chain, effect, toggle_result, bounds[1])
    verified = VerifiedRollbackToggleResult(toggle_result, res_loc, effect.proof_locator, effect.auth_locator, target,
                                            ctx.role_key_ids is not None, *bounds)
    return verified, chain


def verify_rollback_toggle_result(
    *,
    store: CellObjectStorePort,
    toggle_result_locator: ArtifactLocator,
    effect_proof_locator: ArtifactLocator,
    clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None,
    expected_role_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
    allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None,
) -> VerifiedRollbackToggleResult:
    """Verify a `rollback_toggle_result/v1` against its `rollback_toggle` effect proof, B1 target and B4 event chain."""
    ctx = make_rollback_check_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed,
        expected_role_key_ids=expected_role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id)
    bounds = _verify_outer_clock(ctx, clock, previous_clock)
    return _toggle_core(ctx, toggle_result_locator, effect_proof_locator, bounds, allow_unpinned)[0]


# --- rollback query log ---------------------------------------------------------------------
def _query_log_authorization(
    ctx: RollbackCheckContext, toggle_event_locator: object, rollback_protocol_locator: object,
) -> tuple[ArtifactLocator, dict[str, Any], Mapping[str, Any]]:
    toggle_event = ctx.model(toggle_event_locator, RollbackToggleEvent, label="rollback_event_chain.toggle_event")
    auth_loc = toggle_event.authorization_locator
    auth = _load_dict(ctx, auth_loc, AuthorizationReceipt, label=_AUTH)
    _require_dict_signer(ctx, auth, "authorizer", label=_AUTH)
    subject = _require_rollback_authorization(auth, label=_AUTH)
    validate_rollback_target_subject(subject)
    if rollback_protocol_locator is not None:
        expected = _typed_locator(rollback_protocol_locator, field_name="rollback_protocol_locator",
                                  expected_type=RollbackTestProtocol.SCHEMA)
        observed = _dict_loc(subject, "rollback_test_protocol_locator", RollbackTestProtocol.SCHEMA, label=f"{_AUTH}.subject")
        same_locator(observed, expected, field_name="rollback_protocol_locator")
    return auth_loc, auth, subject


def _query_log_effect(
    ctx: RollbackCheckContext, effect_proof_locator: object, toggle_result_locator: object,
    event_locs: tuple[ArtifactLocator, ...], auth_loc: ArtifactLocator, bounds: tuple[int | None, int | None],
    allow_unpinned: bool,
) -> tuple[RollbackToggleResult | None, _VerifiedEffect | None]:
    """Optional toggle result (event locators + clock) and the effect proof (mandatory when signed)."""
    if effect_proof_locator is None and ctx.require_signed:
        raise ClosedValidationError("effect_proof_locator: required when require_signed=True")
    toggle_result, res_loc = None, None
    if toggle_result_locator is not None:
        toggle_result, res_loc = _load_toggle_result(ctx, toggle_result_locator, field_name="rollback_toggle_result_locator")
        for name, expected in zip(_EVENT_LOCATOR_NAMES, event_locs, strict=True):
            same_locator(getattr(toggle_result, name), expected, field_name=f"{_TR}.{name}")
    if effect_proof_locator is None:
        return toggle_result, None
    effect = _load_effect_and_timing(ctx, effect_proof_locator, res_loc, toggle_result, bounds[1], allow_unpinned)
    same_locator(effect.auth_locator, auth_loc, field_name=f"{_EP}.authorization_locator")
    return toggle_result, effect


def verify_rollback_query_log(
    *,
    store: CellObjectStorePort,
    query_log_locator: ArtifactLocator,
    toggle_event_locator: ArtifactLocator,
    feature_flag_ack_locator: ArtifactLocator,
    rollback_drain_locator: ArtifactLocator,
    feature_flag_readback_locator: ArtifactLocator,
    clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None,
    expected_role_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
    allow_unpinned: bool = False,
    effect_proof_locator: ArtifactLocator | None = None,
    rollback_toggle_result_locator: ArtifactLocator | None = None,
    expected_clock_key_id: str | None = None,
    rollback_protocol_locator: ArtifactLocator | None = None,
) -> VerifiedRollbackQueryLog:
    """Verify a `rollback_query_log/v1` (B5/M2/M3/M4); ``effect_proof_locator`` is required when ``require_signed``."""
    ctx = make_rollback_check_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed,
        expected_role_key_ids=expected_role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id)
    bounds = _verify_outer_clock(ctx, clock, previous_clock)
    event_locs = tuple(_typed_locator(loc, field_name=name, expected_type=cls.SCHEMA) for loc, name, cls in (
        (toggle_event_locator, "toggle_event_locator", RollbackToggleEvent),
        (feature_flag_ack_locator, "feature_flag_ack_locator", FeatureFlagAckRecord),
        (rollback_drain_locator, "rollback_drain_locator", RollbackDrainRecord),
        (feature_flag_readback_locator, "feature_flag_readback_locator", FeatureFlagReadbackRecord)))
    auth_loc, auth, subject = _query_log_authorization(ctx, event_locs[0], rollback_protocol_locator)
    toggle_result, effect = _query_log_effect(ctx, effect_proof_locator, rollback_toggle_result_locator, event_locs,
                                              auth_loc, bounds, allow_unpinned)
    target = _verify_target_bindings(ctx, subject, toggle_result=toggle_result)
    reserved = str(auth["issued_at_utc"]) if effect is None else effect.reserved_at_utc
    chain = _verify_chain(ctx, target, event_locs, auth_loc, auth, reserved)
    _check_effect_times(target, chain, effect, toggle_result, bounds[1])
    stats = _verify_query_log_semantics(ctx, target, chain, query_log_locator=query_log_locator)
    _not_after(stats.log_clock.timestamp_us, bounds[1], field_name=f"{_QL}.log_captured_at_utc", bound_name="clock upper bound")
    return VerifiedRollbackQueryLog(stats.query_log, stats.query_log_locator, stats, ctx.role_key_ids is not None, *bounds)


# --- rollback test receipt ------------------------------------------------------------------
def _check_receipt_locators(receipt: RollbackTestReceipt, toggle_result: RollbackToggleResult, target: VerifiedRollbackTarget,
                            chain: VerifiedEventChain) -> None:
    pairs = (
        ("migration_run_context_locator", target.subject["migration_run_context_locator"]),
        ("shadow_acceptance_locator", target.subject["shadow_acceptance_locator"]),
        ("rollback_test_protocol_locator", target.protocol_locator),
        ("rollback_prestate_locator", target.prestate_locator),
        ("rollback_toggle_event_locator", chain.toggle_locator),
        ("feature_flag_ack_locator", toggle_result.feature_flag_ack_locator),
        ("feature_flag_ack_locator", chain.ack.locator()),
        ("rollback_drain_locator", chain.drain_locator),
        ("feature_flag_readback_locator", toggle_result.feature_flag_readback_locator),
        ("feature_flag_readback_locator", chain.readback_record.locator()),
    )
    for name, expected in pairs:
        same_locator(getattr(receipt, name), expected, field_name=f"{_RC}.{name}")


def _check_receipt_times(receipt: RollbackTestReceipt, verified: VerifiedRollbackToggleResult, chain: VerifiedEventChain,
                         stats: DerivedQueryLogStats, upper_us: int | None) -> None:
    completed = _ts_us(receipt.completed_at_utc, field_name=f"{_RC}.completed_at_utc")
    floors = (
        ("feature_flag_readback.readback_epoch_ms", chain.readback_ms * US_PER_MS),
        ("feature_flag_readback.readback_at_utc", chain.readback_clock.timestamp_us),
        ("rollback_query_log.log_captured_at_utc", stats.log_clock.timestamp_us),
        (f"{_TR}.completed_at_utc", _ts_us(verified.toggle_result.completed_at_utc, field_name=f"{_TR}.completed_at_utc")),
    )
    for name, floor in floors:
        if completed < floor:
            raise ClosedValidationError(f"{_RC}.completed_at_utc: precedes {name}")
    valid_until = _ts_us(verified.verified_target.protocol.valid_until_utc, field_name="rollback_test_protocol.valid_until_utc")
    _not_after(completed, valid_until, field_name=f"{_RC}.completed_at_utc", bound_name="protocol.valid_until_utc")
    _not_after(completed, upper_us, field_name=f"{_RC}.completed_at_utc", bound_name="clock upper bound")


def _check_receipt_stats(receipt: RollbackTestReceipt, stats: DerivedQueryLogStats, chain: VerifiedEventChain) -> None:
    exact: tuple[tuple[str, object], ...] = (
        ("gateway_id_set_digest", stats.gateway_id_set_digest),
        ("transition_probe_id_set_digest", stats.transition_probe_id_set_digest),
        ("legacy_id_set_digest", stats.legacy_id_set_digest),
        ("injected_id_set_digest", stats.injected_id_set_digest),
        ("completed_id_set_digest", stats.completed_id_set_digest),
        ("gateway_success_count", stats.gateway_success_count), ("gateway_success_count", GATEWAY_QUERY_COUNT),
        ("legacy_success_count", stats.legacy_success_count), ("legacy_success_count", LEGACY_QUERY_COUNT),
        ("transition_probe_count", stats.transition_probe_count),
        ("active_dispatch_duration_ms", stats.active_dispatch_duration_ms), ("active_dispatch_duration_ms", ACTIVE_DISPATCH_MS),
        ("dispatch_rate_per_second", stats.dispatch_rate_per_second), ("dispatch_rate_per_second", DISPATCH_RATE_RPS),
        ("transition_duration_ms", stats.transition_duration_ms), ("transition_duration_ms", chain.transition_duration_ms),
        ("final_flag_enabled", False),
        ("missing_count", stats.missing_count), ("duplicate_count", stats.duplicate_count),
        ("disallowed_route_count", stats.disallowed_route_count), ("error_count", stats.error_count),
        ("missing_count", 0), ("duplicate_count", 0), ("disallowed_route_count", 0), ("error_count", 0),
    )
    for name, expected in exact:
        require_equal(getattr(receipt, name), expected, field_name=f"{_RC}.{name}")
    if receipt.transition_probe_count < 1 or receipt.transition_duration_ms > MAX_TRANSITION_DURATION_MS:
        raise ClosedValidationError(
            f"{_RC}: transition_probe_count >= 1 and transition_duration_ms <= {MAX_TRANSITION_DURATION_MS} required")


def _load_receipt(ctx: RollbackCheckContext, receipt_locator: object) -> tuple[RollbackTestReceipt, ArtifactLocator]:
    loc = _typed_locator(receipt_locator, field_name="receipt_locator", expected_type=RollbackTestReceipt.SCHEMA)
    receipt = ctx.model(loc, RollbackTestReceipt, label=_RC)
    ctx.require_signer(receipt, "rollback_verifier", label=_RC)
    authenticate_s16_bound_clock(ctx, receipt.clock_attestation_locator, receipt.completed_at_utc, label=_RC)
    return receipt, loc


def verify_rollback_test_receipt(
    *,
    store: CellObjectStorePort,
    receipt_locator: ArtifactLocator,
    clock: ClockAttestation | None = None,
    previous_clock: ClockAttestation | None = None,
    expected_role_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
    allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None,
) -> VerifiedRollbackTestReceipt:
    """Verify a `rollback_test_receipt/v1`: toggle result + effect proof, B1 target, event chain, query log and stats."""
    ctx = make_rollback_check_context(
        store=store, signature_verifier=signature_verifier, require_signed=require_signed,
        expected_role_key_ids=expected_role_key_ids, allow_unpinned=allow_unpinned, expected_clock_key_id=expected_clock_key_id)
    bounds = _verify_outer_clock(ctx, clock, previous_clock)
    receipt, receipt_loc = _load_receipt(ctx, receipt_locator)
    toggle, chain = _toggle_core(ctx, receipt.rollback_toggle_result_locator, receipt.rollback_test_effect_proof_locator,
                                 bounds, allow_unpinned)
    target = _verify_target_bindings(ctx, toggle.verified_target.subject, toggle_result=toggle.toggle_result,
                                     receipt=receipt)
    _check_receipt_locators(receipt, toggle.toggle_result, target, chain)
    stats = _verify_query_log_semantics(ctx, target, chain, query_log_locator=receipt.rollback_query_log_locator)
    _check_receipt_times(receipt, toggle, chain, stats, bounds[1])
    _check_receipt_stats(receipt, stats, chain)
    role_ok = ctx.role_key_ids is not None
    log_verified = VerifiedRollbackQueryLog(stats.query_log, stats.query_log_locator, stats, role_ok, *bounds)
    return VerifiedRollbackTestReceipt(receipt, receipt_loc, toggle, log_verified, role_ok, *bounds)


__all__ = [
    "VerifiedRollbackQueryLog", "VerifiedRollbackTestReceipt", "VerifiedRollbackToggleResult", "verify_rollback_query_log",
    "verify_rollback_test_receipt", "verify_rollback_toggle_result",
]
