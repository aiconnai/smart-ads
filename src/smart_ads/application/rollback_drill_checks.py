"""Pure rollback-drill checks (Subprojeto 14, Wave 2B; ADR-0001 §§12.3, 12.7): signer pins, record clocks, B1 bindings,
B4/M3 event chain and B5/M2/M3/M4 query-log semantics. Every rejection raises ``ClosedValidationError``."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType, SimpleNamespace
from typing import Any, Final, TypeVar

from smart_ads.application.gate3_verification import authenticate_clock_attestation
from smart_ads.application.predecessor_validators import _check_store_and_verifier, _load_verified_p1_model, _ts_us
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, ConsumerFeatureFlagContract
from smart_ads.contracts.consumer import IbviAdsDelegationContext, IbviAdsDelegationContract
from smart_ads.contracts.effects import AuthorizationReceipt, _typed_locator
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord
from smart_ads.contracts.rollback_events import RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_execution import RollbackQueryEntry, RollbackQueryLog, RollbackTestReceipt
from smart_ads.contracts.rollback_execution import RollbackToggleResult, _parse_rollback_target_subject
from smart_ads.contracts.rollback_protocol import (
    ACTIVE_DISPATCH_MS, CLOCK_ATTESTATION_SCHEMA, DISPATCH_RATE_RPS, MAX_DISPATCH_GAP_MS, MAX_TRANSITION_DURATION_MS,
    MIN_DISPATCH_GAP_MS, RollbackPrestateRecord, RollbackTestProtocol, jcs_id_set_digest, sort_key_utf8,
)
from smart_ads.contracts.scalars import ClosedValidationError, validate_ed25519_key_id
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet, ShadowAcceptanceRecord, ShadowModeActivationResult
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_T = TypeVar("_T")
US_PER_MS: Final[int] = 1_000
_MS_PER_S: Final[int] = 1_000
_ROLLBACK_TEST: Final[str] = "rollback_test"
_PRE_SPAN_MS: Final[int] = 19_900
_POST_SPAN_MS: Final[int] = 39_900
_PRE_WINDOW_MS: Final[int] = 20_000
_TRANSITION_ROUTE_FLAGS: Final[frozenset[tuple[str, bool]]] = frozenset({("gateway", True), ("legacy", False)})

# Exact ADR §12.7 (L3574–3641) signer roles.
ROLLBACK_ROLE_KEYS: Final[tuple[str, ...]] = (
    "authorizer", "reservation_service", "toggle_executor", "consumption_ledger", "readiness_builder",
    "consumer_routing_verifier", "policy_owner", "hermes_runtime", "routing_runtime", "rollback_verifier",
)
# S13 `verify_non_pr4_four_record_effect_proof` record slot -> rollback signer role.
_EFFECT_SLOT_ROLES: Final[Mapping[str, str]] = MappingProxyType({
    "authorization": "authorizer", "reservation": "reservation_service", "execution": "toggle_executor",
    "consumption": "consumption_ledger", "effect_proof": "readiness_builder",
})
_Members = tuple[tuple[str, object], ...]


def require_equal(observed: object, expected: object, *, field_name: str) -> None:
    """Exact type + value equality (``True != 1``)."""
    if type(observed) is not type(expected) or observed != expected:
        raise ClosedValidationError(f"{field_name}: expected {expected!r}, got {observed!r}")


def same_locator(observed: ArtifactLocator, expected: ArtifactLocator, *, field_name: str) -> None:
    """Exact JCS identity of two artifact locators."""
    if canonicalize_jcs(observed.to_dict()) != canonicalize_jcs(expected.to_dict()):
        raise ClosedValidationError(f"{field_name}: does not match the verified chain")


def _all_equal(label: str, members: _Members) -> None:
    """Every ``(name, value)`` member must equal the first member (exact type and value)."""
    anchor_name, anchor = members[0]
    for name, value in members[1:]:
        if type(value) is not type(anchor) or value != anchor:
            raise ClosedValidationError(f"{label}: {name} does not match {anchor_name}")


def _require_mode(record: Any, *, label: str) -> None:
    require_equal(record.rollback_mode, _ROLLBACK_TEST, field_name=f"{label}.rollback_mode")


def check_role_key_ids(value: object, *, require_signed: object, allow_unpinned: object) -> Mapping[str, str] | None:
    """Validate the exact 10-role signer map: valid `key:ed25519:` ids, pairwise distinct (``len(set) == 10``)."""
    for name, flag in (("require_signed", require_signed), ("allow_unpinned", allow_unpinned)):
        if type(flag) is not bool:
            raise ClosedValidationError(f"{name}: expected bool")
    if value is None:
        if require_signed and not allow_unpinned:
            raise ClosedValidationError("expected_role_key_ids: required when require_signed=True and allow_unpinned=False")
        return None
    if not isinstance(value, Mapping):
        raise ClosedValidationError("expected_role_key_ids: expected mapping of role -> key id")
    if set(value) != set(ROLLBACK_ROLE_KEYS):
        raise ClosedValidationError(f"expected_role_key_ids: must pin exactly the 10 roles {list(ROLLBACK_ROLE_KEYS)!r}")
    checked = {role: validate_ed25519_key_id(value[role], field_name=f"expected_role_key_ids[{role!r}]")
               for role in ROLLBACK_ROLE_KEYS}
    if len(set(checked.values())) != len(ROLLBACK_ROLE_KEYS):
        raise ClosedValidationError("expected_role_key_ids: the 10 role key ids must be pairwise distinct")
    return MappingProxyType(checked)


def effect_key_map_from_roles(roles: Mapping[str, str] | None) -> Mapping[str, str] | None:
    """Translate the 10-role map into S13's exact 5 effect record-slot keys."""
    return None if roles is None else MappingProxyType({slot: roles[role] for slot, role in _EFFECT_SLOT_ROLES.items()})


@dataclass(frozen=True, slots=True)
class RollbackCheckContext:
    """Validated store / signature / pin settings shared by every rollback check."""
    store: CellObjectStorePort
    verifier: P1SignatureVerifierPort | None
    require_signed: bool
    role_key_ids: Mapping[str, str] | None
    clock_key_id: str | None

    def model(self, locator: object, cls: type[_T], *, label: str) -> _T:
        checked = _typed_locator(locator, field_name=label, expected_type=cls.SCHEMA)  # type: ignore[attr-defined]
        return _load_verified_p1_model(self.store, checked, cls, signature_verifier=self.verifier,
                                       require_signed=self.require_signed, label=label)

    def require_signer(self, record: Any, role: str, *, label: str) -> None:
        integrity = getattr(record, "integrity", None)
        if self.role_key_ids is not None and (integrity is None or integrity.key_id != self.role_key_ids[role]):
            raise ClosedValidationError(f"{label}.integrity.key_id: does not match expected_role_key_ids[{role!r}]")


def make_rollback_check_context(
    *, store: object, signature_verifier: object, require_signed: object,
    expected_role_key_ids: object = None, allow_unpinned: object = False, expected_clock_key_id: object = None,
) -> RollbackCheckContext:
    """Validate store/verifier/flags, the 10-role signer map and the optional clock signer pin."""
    checked_store, checked_ver, checked_req = _check_store_and_verifier(store, signature_verifier, require_signed)
    roles = check_role_key_ids(expected_role_key_ids, require_signed=checked_req, allow_unpinned=allow_unpinned)
    clock_key = None if expected_clock_key_id is None else validate_ed25519_key_id(
        expected_clock_key_id, field_name="expected_clock_key_id")
    return RollbackCheckContext(checked_store, checked_ver, checked_req, roles, clock_key)


@dataclass(frozen=True, slots=True)
class BoundClock:
    """Authenticated `ClockAttestation` whose freshness interval contains the bound record timestamp."""
    clock: ClockAttestation
    lower_us: int
    upper_us: int
    uncertainty_ms: int
    timestamp_us: int


def authenticate_bound_clock(ctx: RollbackCheckContext, locator: object, timestamp_utc: object, *, label: str) -> BoundClock:
    """Resolve + P1-authenticate ``locator`` and require ``timestamp_utc`` inside ``[lower, upper]``."""
    field = f"{label}.clock_attestation"
    loc = _typed_locator(locator, field_name=field, expected_type=CLOCK_ATTESTATION_SCHEMA)
    loaded = _load_verified_p1_model(ctx.store, loc, ClockAttestation, signature_verifier=ctx.verifier,
                                     require_signed=ctx.require_signed, label=field)
    clock = authenticate_clock_attestation(loaded, field_name=field, store=ctx.store,
                                           signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    if ctx.clock_key_id is not None and (clock.integrity is None or clock.integrity.key_id != ctx.clock_key_id):
        raise ClosedValidationError(f"{field}.integrity.key_id: does not match expected_clock_key_id")
    lower_us, upper_us = clock.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)
    ts_us = _ts_us(timestamp_utc, field_name=f"{label}.timestamp")
    if not lower_us <= ts_us <= upper_us:
        raise ClosedValidationError(f"{label}: timestamp outside authenticated clock interval [lower, upper]")
    return BoundClock(clock, lower_us, upper_us, clock.uncertainty_ms, ts_us)


@dataclass(frozen=True, slots=True)
class VerifiedRollbackTarget:
    """`rollback_target` subject with every predecessor resolved and B1/M8 cross-checked."""
    subject: Mapping[str, Any]
    protocol: RollbackTestProtocol
    protocol_locator: ArtifactLocator
    prestate: RollbackPrestateRecord
    prestate_locator: ArtifactLocator
    shadow_acceptance: ShadowAcceptanceRecord
    activation: ShadowModeActivationResult
    readback: ConsumerDeploymentReadback
    flag_contract: ConsumerFeatureFlagContract
    delegation: IbviAdsDelegationContract
    delegation_ctx: IbviAdsDelegationContext
    prestate_clock: BoundClock
    flag_probe_clock: BoundClock
    health_probe_clock: BoundClock


def _opt(obj: Any, attr: str, name: str) -> _Members:
    return () if obj is None else ((name, getattr(obj, attr)),)


def _b1_groups(p: SimpleNamespace) -> tuple[tuple[str, _Members], ...]:
    s, tr, rc, rb_loc = p.s, p.toggle_result, p.receipt, p.activation.consumer_deployment_readback_locator
    run, pre, acc = "migration_run_context_locator", "rollback_prestate_locator", "shadow_acceptance_locator"
    proto, ff = "rollback_test_protocol_locator", "consumer_feature_flag_contract_locator"
    dg = "ibvi_ads_delegation_contract_locator"
    rb, rbd = "consumer_deployment_readback_locator", "consumer_deployment_readback_digest"
    probe = p.prestate.flag_readback_probe
    run_members = tuple((name, getattr(getattr(p, attr), run)) for name, attr in (
        ("protocol", "protocol"), ("prestate", "prestate"), ("shadow_acceptance", "acceptance"), ("activation", "activation"),
        ("flag_contract", "flag"), ("delegation", "delegation"), ("readback", "readback")))
    locators = (
        (run, (("subject", s[run]), *run_members, *_opt(tr, run, "toggle_result"), *_opt(rc, run, "receipt"))),
        (pre, (("subject", s[pre]), ("protocol", p.protocol.prestate_record_locator), *_opt(rc, pre, "receipt"))),
        (acc, (("subject", s[acc]), *_opt(rc, acc, "receipt"))),
        (proto, (("subject", s[proto]), *_opt(tr, "rollback_protocol_locator", "toggle_result"), *_opt(rc, proto, "receipt"))),
        (ff, (("subject", s[ff]), ("prestate", p.prestate.consumer_feature_flag_contract_locator),
              ("activation", p.activation.consumer_feature_flag_contract_locator),
              ("readback", p.readback.feature_flag_contract_locator), *_opt(tr, ff, "toggle_result"))),
        (dg, (("subject", s[dg]), ("flag_contract", p.flag.ibvi_ads_delegation_contract_locator),
              ("readback", p.readback.ibvi_ads_delegation_contract_locator),
              ("prestate", p.prestate.ibvi_ads_delegation_contract_locator), *_opt(tr, dg, "toggle_result"))),
        (rb, (("subject", s[rb]), ("prestate", p.prestate.consumer_deployment_readback_locator), ("activation", rb_loc),
              *_opt(tr, rb, "toggle_result"))),
        (rbd, (("subject", s[rbd]), ("readback.locator().content_digest", rb_loc.content_digest),
               ("prestate", p.prestate.consumer_deployment_readback_digest))),
    )
    identity = tuple(
        (name, (("subject", s[name]), ("readback", getattr(p.readback, name)), ("activation", getattr(p.activation, name)),
                ("prestate", getattr(p.prestate, name)), ("flag_contract", getattr(p.flag, name)),
                ("delegation", getattr(p.delegation, name)), *_opt(tr, name, "toggle_result")))
        for name in ("consumer_repository", "consumer_commit_sha")
    )
    return (*locators, *identity,
        ("flag_key", (("flag_contract", p.flag.flag_key), ("readback.live_flag_key", p.readback.live_flag_key),
                      ("protocol", p.protocol.flag_key), ("prestate.flag_readback_probe", probe.flag_key),
                      ("activation", p.activation.flag_key), *_opt(tr, "flag_key", "toggle_result"))),
        ("routing_target", (("subject", s["routing_target"]), ("prestate", p.prestate.routing_target),
                            ("prestate.flag_readback_probe", probe.routing_target),
                            ("protocol", p.protocol.routing_target), ("activation", p.activation.routing_target),
                            *_opt(tr, "routing_target", "toggle_result"))),
    )


def _load_target_parts(ctx: RollbackCheckContext, s: Mapping[str, Any], toggle_result: Any, receipt: Any) -> SimpleNamespace:
    lbl = "rollback_target"
    acceptance = ctx.model(s["shadow_acceptance_locator"], ShadowAcceptanceRecord, label=f"{lbl}.shadow_acceptance")
    activation = ctx.model(acceptance.shadow_mode_activation_result_locator, ShadowModeActivationResult,
                           label=f"{lbl}.shadow_mode_activation")
    loaded = {name: ctx.model(s[key], cls, label=f"{lbl}.{key.removesuffix('_locator')}") for name, key, cls in (
        ("protocol", "rollback_test_protocol_locator", RollbackTestProtocol),
        ("prestate", "rollback_prestate_locator", RollbackPrestateRecord),
        ("flag", "consumer_feature_flag_contract_locator", ConsumerFeatureFlagContract),
        ("delegation", "ibvi_ads_delegation_contract_locator", IbviAdsDelegationContract))}
    return SimpleNamespace(
        s=s, acceptance=acceptance, activation=activation, toggle_result=toggle_result, receipt=receipt, **loaded,
        readback=ctx.model(activation.consumer_deployment_readback_locator, ConsumerDeploymentReadback,
                           label=f"{lbl}.consumer_deployment_readback"),
        delegation_ctx=ctx.model(activation.ibvi_ads_delegation_context_locator, IbviAdsDelegationContext,
                                 label=f"{lbl}.ibvi_ads_delegation_context"),
    )


def _check_target_states(ctx: RollbackCheckContext, p: SimpleNamespace) -> None:
    lbl, acc = "rollback_target", p.acceptance
    _typed_locator(acc.operational_read_proof_set_locator, expected_type=OperationalReadProofSet.SCHEMA,
                   field_name=f"{lbl}.shadow_acceptance.operational_read_proof_set_locator")
    same_locator(p.activation.locator(), acc.shadow_mode_activation_result_locator,
                 field_name=f"{lbl}.shadow_acceptance.shadow_mode_activation_result_locator")
    require_equal(p.activation.shadow_mode_enabled, True, field_name=f"{lbl}.shadow_mode_activation.shadow_mode_enabled")
    _require_mode(p.prestate, label=f"{lbl}.rollback_prestate")
    for ctx_attr, dg_attr in (("host_conductor_ref", "host_conductor_ref"), ("front_ref", "front_ref"),
                              ("route", "delegated_route")):
        require_equal(getattr(p.delegation_ctx, ctx_attr), getattr(p.delegation, dg_attr),
                      field_name=f"{lbl}.ibvi_ads_delegation_context.{ctx_attr}")
    for record, role, name in ((p.protocol, "policy_owner", "rollback_test_protocol"),
                               (p.prestate, "rollback_verifier", "rollback_prestate"),
                               (p.toggle_result, "consumer_routing_verifier", "rollback_toggle_result"),
                               (p.receipt, "rollback_verifier", "rollback_test_receipt")):
        if record is not None:
            ctx.require_signer(record, role, label=f"{lbl}.{name}")


def verify_rollback_target_bindings(
    ctx: RollbackCheckContext, subject: Mapping[str, Any], *,
    toggle_result: RollbackToggleResult | None = None, receipt: RollbackTestReceipt | None = None,
) -> VerifiedRollbackTarget:
    """Resolve `rollback_target` predecessors; Spec B1 equalities, M8 probe clocks, ``accepted_at_utc <= prestate``."""
    for name, value, cls in (("toggle_result", toggle_result, RollbackToggleResult), ("receipt", receipt, RollbackTestReceipt)):
        if value is not None and type(value) is not cls:
            raise ClosedValidationError(f"{name}: expected {cls.__name__} or None")
    parsed = MappingProxyType(_parse_rollback_target_subject(subject, "rollback_target_subject"))
    p = _load_target_parts(ctx, parsed, toggle_result, receipt)
    _check_target_states(ctx, p)
    for name, members in _b1_groups(p):
        _all_equal(f"rollback_target.{name}", members)
    lbl, prestate = "rollback_target.rollback_prestate", p.prestate
    clocks = (authenticate_bound_clock(ctx, prestate.clock_attestation_locator, prestate.recorded_at_utc, label=lbl), *(
        authenticate_bound_clock(ctx, probe.probe_clock_attestation_locator, probe.probed_at_utc, label=f"{lbl}.{name}")
        for name, probe in (("flag_readback_probe", prestate.flag_readback_probe),
                            ("fallback_health_probe", prestate.fallback_health_probe))))
    for name, bound in (("flag_readback_probe", clocks[1]), ("fallback_health_probe", clocks[2])):
        if bound.timestamp_us > clocks[0].timestamp_us:
            raise ClosedValidationError(f"{lbl}.{name}.probed_at_utc: must not be after recorded_at_utc")
    accepted = "rollback_target.shadow_acceptance.accepted_at_utc"
    if _ts_us(p.acceptance.accepted_at_utc, field_name=accepted) > clocks[0].timestamp_us:
        raise ClosedValidationError(f"{accepted}: must not be after rollback_prestate.recorded_at_utc")
    return VerifiedRollbackTarget(
        parsed, p.protocol, parsed["rollback_test_protocol_locator"], p.prestate, parsed["rollback_prestate_locator"],
        p.acceptance, p.activation, p.readback, p.flag, p.delegation, p.delegation_ctx, *clocks,
    )


@dataclass(frozen=True, slots=True)
class VerifiedEventChain:
    """Causally bound toggle -> ack -> drain -> readback chain with authenticated clocks (epoch ms)."""
    toggle_event: RollbackToggleEvent
    toggle_locator: ArtifactLocator
    ack: FeatureFlagAckRecord
    drain: RollbackDrainRecord
    drain_locator: ArtifactLocator
    readback_record: FeatureFlagReadbackRecord
    toggle_clock: BoundClock
    ack_clock: BoundClock
    drain_clock: BoundClock
    readback_clock: BoundClock
    toggle_ms: int
    ack_ms: int
    drain_ms: int
    readback_ms: int
    transition_duration_ms: int


_EVENT_SPECS: Final[tuple[tuple[type, str, str, str], ...]] = (
    (RollbackToggleEvent, "toggle_event", "toggle_executor", "toggled_at_utc"),
    (FeatureFlagAckRecord, "feature_flag_ack", "hermes_runtime", "acked_at_utc"),
    (RollbackDrainRecord, "rollback_drain", "routing_runtime", "drained_at_utc"),
    (FeatureFlagReadbackRecord, "feature_flag_readback", "hermes_runtime", "readback_at_utc"),
)


def _check_event_links(ctx: RollbackCheckContext, target: VerifiedRollbackTarget, events: tuple[Any, ...],
                       auth_loc: ArtifactLocator) -> None:
    lbl, (tog, ack, drn, rbk), pr = "rollback_event_chain", events, target.protocol
    toggle_loc, drain_loc = tog.locator(), drn.locator()
    for (_, name, role, _), record in zip(_EVENT_SPECS, events, strict=True):
        _require_mode(record, label=f"{lbl}.{name}")
        ctx.require_signer(record, role, label=f"{lbl}.{name}")
        require_equal(record.migration_run_context_locator, target.subject["migration_run_context_locator"],
                      field_name=f"{lbl}.{name}.migration_run_context_locator")
    require_equal(tog.authorization_locator, auth_loc, field_name=f"{lbl}.toggle_event.authorization_locator")
    require_equal(ack.toggle_event_locator, toggle_loc, field_name=f"{lbl}.feature_flag_ack.toggle_event_locator")
    require_equal(drn.toggle_event_locator, toggle_loc, field_name=f"{lbl}.rollback_drain.toggle_event_locator")
    require_equal(rbk.drain_record_locator, drain_loc, field_name=f"{lbl}.feature_flag_readback.drain_record_locator")
    if len(pr.boundary_probe_ids) < 1:
        raise ClosedValidationError(f"{lbl}: protocol.boundary_probe_ids must be non-empty")
    _all_equal(f"{lbl}.boundary_query_ids", (("protocol.boundary_probe_ids", tuple(pr.boundary_probe_ids)),
               ("toggle_event.boundary_query_ids", tuple(tog.boundary_query_ids)),
               ("feature_flag_ack.observed_boundary_query_ids", tuple(ack.observed_boundary_query_ids))))
    for attr in ("flag_key", "routing_target"):
        _all_equal(f"{lbl}.{attr}", (("protocol", getattr(pr, attr)), ("toggle_event", getattr(tog, attr)),
                   ("feature_flag_ack", getattr(ack, attr)), ("feature_flag_readback", getattr(rbk, attr))))


def _check_chronology(target: VerifiedRollbackTarget, auth_us: int, reservation_us: int, ms: tuple[int, int, int, int]) -> None:
    lbl, pr = "rollback_event_chain", target.protocol
    points = (
        ("protocol.issued_at_utc", _ts_us(pr.issued_at_utc, field_name=f"{lbl}.protocol.issued_at_utc")),
        ("authorization.issued_at_utc", auth_us), ("reservation.reserved_at_utc", reservation_us),
        ("prestate.recorded_at_utc", target.prestate_clock.timestamp_us),
        ("toggle_epoch_ms", ms[0] * US_PER_MS), ("ack_epoch_ms", ms[1] * US_PER_MS),
        ("drain_epoch_ms", ms[2] * US_PER_MS), ("readback_epoch_ms", ms[3] * US_PER_MS),
        ("protocol.valid_until_utc", _ts_us(pr.valid_until_utc, field_name=f"{lbl}.protocol.valid_until_utc")),
    )
    for (prev_name, prev), (name, value) in zip(points, points[1:]):
        if value < prev:
            raise ClosedValidationError(f"{lbl}: chronology violated ({prev_name} > {name})")
    if _ts_us(target.shadow_acceptance.accepted_at_utc, field_name=f"{lbl}.shadow_acceptance.accepted_at_utc") > auth_us:
        raise ClosedValidationError(
            f"{lbl}: chronology violated (shadow_acceptance.accepted_at_utc > authorization.issued_at_utc)")


def verify_rollback_event_chain(
    ctx: RollbackCheckContext, target: VerifiedRollbackTarget, *, toggle_event_locator: ArtifactLocator,
    feature_flag_ack_locator: ArtifactLocator, rollback_drain_locator: ArtifactLocator,
    feature_flag_readback_locator: ArtifactLocator, authorization_locator: ArtifactLocator,
    authorization_issued_at_utc: str, reservation_reserved_at_utc: str,
) -> VerifiedEventChain:
    """Enforce Spec B4/M3: mode, signer pins, per-event clocks, causal links, strict chronology, worst-case transition."""
    if type(target) is not VerifiedRollbackTarget:
        raise ClosedValidationError("target: expected VerifiedRollbackTarget")
    locs = (toggle_event_locator, feature_flag_ack_locator, rollback_drain_locator, feature_flag_readback_locator)
    events = tuple(ctx.model(loc, cls, label=f"rollback_event_chain.{name}")
                   for loc, (cls, name, _, _) in zip(locs, _EVENT_SPECS, strict=True))
    auth_loc = _typed_locator(authorization_locator, field_name="authorization_locator",
                              expected_type=AuthorizationReceipt.SCHEMA)
    _check_event_links(ctx, target, events, auth_loc)
    clocks = tuple(authenticate_bound_clock(ctx, rec.clock_attestation_locator, getattr(rec, ts),
                                            label=f"rollback_event_chain.{name}")
                   for rec, (_, name, _, ts) in zip(events, _EVENT_SPECS, strict=True))
    tog, ack, drn, rbk = events
    ms = (tog.toggle_epoch_ms, ack.ack_epoch_ms, drn.drain_epoch_ms, rbk.readback_epoch_ms)
    auth_us = _ts_us(authorization_issued_at_utc, field_name="authorization_issued_at_utc")
    reservation_us = _ts_us(reservation_reserved_at_utc, field_name="reservation_reserved_at_utc")
    _check_chronology(target, auth_us, reservation_us, ms)
    worst = (ms[2] - ms[0]) + 2 * max(c.uncertainty_ms for c in clocks[:3])
    if worst > MAX_TRANSITION_DURATION_MS:
        raise ClosedValidationError(
            f"rollback_event_chain: worst-case transition duration {worst} ms exceeds {MAX_TRANSITION_DURATION_MS} ms")
    return VerifiedEventChain(tog, tog.locator(), ack, drn, drn.locator(), rbk, *clocks, *ms, ms[2] - ms[0])


@dataclass(frozen=True, slots=True)
class DerivedQueryLogStats:
    """Verifier-derived query-log statistics and ID-set digests (never trusted from the receipt)."""
    query_log: RollbackQueryLog
    query_log_locator: ArtifactLocator
    log_clock: BoundClock
    margin_toggle_ms: int
    margin_drain_ms: int
    gateway_id_set_digest: str
    transition_probe_id_set_digest: str
    legacy_id_set_digest: str
    injected_id_set_digest: str
    completed_id_set_digest: str
    gateway_success_count: int
    legacy_success_count: int
    transition_probe_count: int
    active_dispatch_duration_ms: int
    dispatch_rate_per_second: int
    transition_duration_ms: int
    pre_start_ms: int
    post_start_ms: int
    missing_count: int
    duplicate_count: int
    disallowed_route_count: int
    error_count: int


_Entries = tuple[RollbackQueryEntry, ...]


def _partition(entries: _Entries, toggle_ms: int, drain_ms: int, m_tog: int, m_drn: int) -> tuple[_Entries, _Entries, _Entries]:
    phases: tuple[list[RollbackQueryEntry], ...] = ([], [], [])
    for entry in entries:
        d = entry.dispatch_epoch_ms
        if toggle_ms - m_tog <= d < toggle_ms or drain_ms < d <= drain_ms + m_drn:
            raise ClosedValidationError(
                f"rollback_query_log.entries[{entry.query_id!r}]: dispatched inside a cross-clock guard band")
        phases[0 if d < toggle_ms - m_tog else 1 if d <= drain_ms else 2].append(entry)
    return tuple(phases[0]), tuple(phases[1]), tuple(phases[2])


def _check_phase(name: str, entries: _Entries, expected_ids: tuple[str, ...], *, route: str | None, flag: bool | None) -> None:
    lbl = f"rollback_query_log.{name}"
    if {e.query_id for e in entries} != set(expected_ids) or len(entries) != len(expected_ids):
        raise ClosedValidationError(f"{lbl}: dispatched query ids differ from the protocol-committed set")
    for entry in entries:
        if route is not None and entry.route != route:
            raise ClosedValidationError(f"{lbl}[{entry.query_id!r}].route: expected {route!r}")
        if flag is not None and entry.observed_flag_enabled is not flag:
            raise ClosedValidationError(f"{lbl}[{entry.query_id!r}].observed_flag_enabled: expected {flag!r}")
        if route is None and (entry.route, entry.observed_flag_enabled) not in _TRANSITION_ROUTE_FLAGS:
            raise ClosedValidationError(f"{lbl}[{entry.query_id!r}]: contradictory route/observed_flag_enabled pair")
        if entry.status != "ok":
            raise ClosedValidationError(f"{lbl}[{entry.query_id!r}].status: expected 'ok'")


def _check_cadence(name: str, entries: _Entries, *, span_ms: int) -> tuple[int, int]:
    dispatches = sorted(e.dispatch_epoch_ms for e in entries)
    for prev, cur in zip(dispatches, dispatches[1:]):
        if not MIN_DISPATCH_GAP_MS <= cur - prev <= MAX_DISPATCH_GAP_MS:
            raise ClosedValidationError(f"rollback_query_log.{name}: inter-dispatch gap {cur - prev} ms outside"
                                        f" [{MIN_DISPATCH_GAP_MS}, {MAX_DISPATCH_GAP_MS}]")
    if dispatches[-1] != dispatches[0] + span_ms:
        raise ClosedValidationError(f"rollback_query_log.{name}: last dispatch must equal first dispatch + {span_ms} ms")
    return dispatches[0], dispatches[-1]


def _check_anchors(target: VerifiedRollbackTarget, chain: VerifiedEventChain, log: RollbackQueryLog, clock: BoundClock,
                   spans: tuple[tuple[int, int], tuple[int, int]], m_tog: int, m_drn: int) -> None:
    """Phase anchors plus `log_captured_at_utc` in ``[last dispatch/completion, protocol.valid_until_utc]``."""
    lbl, (pre, post) = "rollback_query_log", spans
    if pre[0] + _PRE_WINDOW_MS > chain.toggle_ms - m_tog:
        raise ClosedValidationError(f"{lbl}.pre_toggle: active window must end by toggle_ms - M_tog")
    if target.prestate_clock.timestamp_us > pre[0] * US_PER_MS:
        raise ClosedValidationError(f"{lbl}.pre_toggle: prestate.recorded_at_utc must not be after pre_start_ms")
    if post[0] < max(chain.readback_ms, chain.drain_ms + m_drn + 1):
        raise ClosedValidationError(f"{lbl}.post_drain: post_start_ms must be >= max(readback_ms, drain_ms + M_drn + 1)")
    last_completion = max(e.completion_epoch_ms for e in log.entries)
    if clock.timestamp_us < max(post[1], last_completion) * US_PER_MS:
        raise ClosedValidationError(f"{lbl}.log_captured_at_utc: precedes the last post-drain dispatch or completion")
    if clock.timestamp_us > _ts_us(target.protocol.valid_until_utc, field_name="protocol.valid_until_utc"):
        raise ClosedValidationError(f"{lbl}.log_captured_at_utc: after protocol.valid_until_utc")


def _check_drain_set(entries: _Entries, chain: VerifiedEventChain, boundary: tuple[str, ...], m_tog: int) -> None:
    """Exact drain set; a pre-toggle completion inside ``[toggle_ms - M_tog, toggle_ms)`` is cross-clock ambiguous."""
    lbl, toggle_ms = "rollback_query_log.drain", chain.toggle_ms
    for e in entries:
        if e.dispatch_epoch_ms < toggle_ms - m_tog and toggle_ms - m_tog <= e.completion_epoch_ms < toggle_ms:
            raise ClosedValidationError(
                f"{lbl}[{e.query_id!r}]: completion_epoch_ms inside the ambiguous [toggle_ms - M_tog, toggle_ms) band")
    inflight = {e.query_id for e in entries if e.dispatch_epoch_ms < toggle_ms - m_tog and e.completion_epoch_ms >= toggle_ms}
    expected = tuple(sorted(inflight | set(boundary), key=sort_key_utf8))
    if tuple(chain.drain.drained_query_ids) != expected:
        raise ClosedValidationError(f"{lbl}: drain.drained_query_ids differ from derived in-flight + boundary probe set")
    by_id = {e.query_id: e for e in entries}
    for query_id in expected:
        if by_id[query_id].completion_epoch_ms > chain.drain_ms:
            raise ClosedValidationError(f"{lbl}[{query_id!r}]: completion_epoch_ms after drain_epoch_ms")


def _sorted_ids(entries: _Entries) -> tuple[str, ...]:
    return tuple(sorted({e.query_id for e in entries}, key=sort_key_utf8))


def verify_rollback_query_log_semantics(
    ctx: RollbackCheckContext, target: VerifiedRollbackTarget, chain: VerifiedEventChain, *, query_log_locator: ArtifactLocator,
) -> DerivedQueryLogStats:
    """Spec B5/M2/M3/M4: guard-band partitioning by dispatch time, cadence, drain set, rate, digests, zero-defect counts."""
    if type(target) is not VerifiedRollbackTarget or type(chain) is not VerifiedEventChain:
        raise ClosedValidationError("query log semantics: expected VerifiedRollbackTarget and VerifiedEventChain")
    lbl = "rollback_query_log"
    log = ctx.model(query_log_locator, RollbackQueryLog, label=lbl)
    _require_mode(log, label=lbl)
    ctx.require_signer(log, "rollback_verifier", label=lbl)
    require_equal(log.migration_run_context_locator, target.subject["migration_run_context_locator"],
                  field_name=f"{lbl}.migration_run_context_locator")
    require_equal(log.toggle_event_locator, chain.toggle_locator, field_name=f"{lbl}.toggle_event_locator")
    clock = authenticate_bound_clock(ctx, log.clock_attestation_locator, log.log_captured_at_utc, label=lbl)
    m_tog = clock.uncertainty_ms + chain.toggle_clock.uncertainty_ms
    m_drn = clock.uncertainty_ms + chain.drain_clock.uncertainty_ms
    entries, pr = tuple(log.entries), target.protocol
    duplicates = len(entries) - len({e.query_id for e in entries})
    if duplicates != 0:
        raise ClosedValidationError(f"{lbl}.entries: {duplicates} duplicate query_id value(s)")
    for entry in entries:
        require_equal(entry.boundary_member, entry.query_id in pr.boundary_probe_ids,
                      field_name=f"{lbl}[{entry.query_id!r}].boundary_member")
    pre, transition, post = _partition(entries, chain.toggle_ms, chain.drain_ms, m_tog, m_drn)
    _check_phase("pre_toggle", pre, pr.gateway_query_ids, route="gateway", flag=True)
    _check_phase("transition_probe", transition, pr.boundary_probe_ids, route=None, flag=None)
    _check_phase("post_drain", post, pr.legacy_query_ids, route="legacy", flag=False)
    pre_span = _check_cadence("pre_toggle", pre, span_ms=_PRE_SPAN_MS)
    post_span = _check_cadence("post_drain", post, span_ms=_POST_SPAN_MS)
    _check_anchors(target, chain, log, clock, (pre_span, post_span), m_tog, m_drn)
    _check_drain_set(entries, chain, pr.boundary_probe_ids, m_tog)
    injected, rate = _sorted_ids(entries), (len(pre) + len(post)) * _MS_PER_S // ACTIVE_DISPATCH_MS  # (gateway + legacy) / s
    require_equal(injected, tuple(pr.precommitted_query_ids), field_name="rollback_query_log.injected_ids")
    for expected_rate in (pr.expected_rate_per_second, DISPATCH_RATE_RPS):
        require_equal(rate, expected_rate, field_name="rollback_query_log.dispatch_rate_per_second")
    return DerivedQueryLogStats(
        log, log.locator(), clock, m_tog, m_drn, jcs_id_set_digest(_sorted_ids(pre)), jcs_id_set_digest(_sorted_ids(transition)),
        jcs_id_set_digest(_sorted_ids(post)), jcs_id_set_digest(injected),
        jcs_id_set_digest(_sorted_ids(tuple(e for e in entries if e.status == "ok"))),
        len(pre), len(post), len(transition), ACTIVE_DISPATCH_MS, rate,
        chain.transition_duration_ms, pre_span[0], post_span[0],
        missing_count=0, duplicate_count=duplicates, disallowed_route_count=0, error_count=0,
    )


__all__ = [
    "ROLLBACK_ROLE_KEYS", "US_PER_MS", "BoundClock", "DerivedQueryLogStats", "RollbackCheckContext", "VerifiedEventChain",
    "VerifiedRollbackTarget", "authenticate_bound_clock", "check_role_key_ids", "effect_key_map_from_roles",
    "make_rollback_check_context", "require_equal", "same_locator", "verify_rollback_event_chain",
    "verify_rollback_query_log_semantics", "verify_rollback_target_bindings",
]
