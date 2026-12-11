"""Pure admission/authorization/call bindings and Gate-3 freshness equations (NON-PRODUCTION).

ADR-0001 §5.3 L934–950: the same equations run immediately before reservation (first check) and
again after credential materialization but before transport construction (second check).
Every failure raises ``CheckFailure`` carrying a static code; callers map it to a public error.
No I/O, no ambient clock: all time comes from the injected authenticated ``ResolvedClockState``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.contracts.effects import (
    EFFECT_ACTION_MATRIX,
    AuthorizationReceipt,
    EffectActionSpec,
    ProviderCallTarget,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from smart_ads.contracts.schemas import compute_schema_bundle_digest
from smart_ads.ports.cell_runtime import ResolvedClockState, ResolvedGate3SelectionState
from smart_ads.ports.provider import AdmittedProviderCall

_US_PER_S: Final[int] = 1_000_000
_SIDES_BY_PURPOSE: Final[dict[str, frozenset[str]]] = {
    "live_verification_7b": frozenset({"candidate", "reference"}),
    "operational_read": frozenset({"operational"}),
}
_ROLE_BY_PURPOSE: Final[dict[str, str]] = {
    "live_verification_7b": "certification",
    "operational_read": "operational_renewal",
}


class CheckFailure(Exception):
    """Internal, redacted check failure; ``code`` is a static identifier."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ClockBounds:
    """Authenticated clock interval ``[lower_us, upper_us]`` plus the point estimate."""

    lower_us: int
    upper_us: int
    now_us: int


@dataclass(frozen=True, slots=True)
class FreshnessInputs:
    """Everything the shared first/second check needs; ``pinned_*`` are None before reservation."""

    clock_state: ResolvedClockState
    selection: ResolvedGate3SelectionState
    authorization: AuthorizationReceipt
    bundle: AdmittedCollectionBundle
    expected_selection_locator: ArtifactLocator
    expected_role: str
    pinned_fingerprint_digest: str | None = None
    previous_lower_us: int | None = None
    previous_now_us: int | None = None


def _fail(code: str) -> CheckFailure:
    return CheckFailure(code)


def action_spec_for_side(call_side: str) -> EffectActionSpec:
    """Return the unique ``provider_call_target`` effect-matrix row for ``call_side``."""
    for spec in EFFECT_ACTION_MATRIX.values():
        if spec.call_side == call_side:
            return spec
    raise _fail("unknown_call_side")


def check_purpose_and_side(bundle: AdmittedCollectionBundle, call_side: str) -> None:
    """Live calls require a live purpose whose permitted sides include ``call_side``."""
    allowed = _SIDES_BY_PURPOSE.get(bundle.admitted.collection_purpose)
    if allowed is None:
        raise _fail("purpose_forbids_live_call")
    if call_side not in allowed:
        raise _fail("call_side_not_permitted_for_purpose")


def expected_selection(bundle: AdmittedCollectionBundle) -> tuple[ArtifactLocator, str]:
    """Locator and role of the Gate-3 selection that admission bound for this purpose."""
    purpose = bundle.admitted.collection_purpose
    locators = bundle.admitted.purpose_prerequisite_locators
    role = _ROLE_BY_PURPOSE.get(purpose)
    locator = (
        locators.gate3_selection_receipt_locator
        if purpose == "live_verification_7b"
        else locators.gate3_operational_renewal_locator
    )
    if role is None or locator is None:
        raise _fail("missing_gate3_selection_binding")
    return locator, role


def check_authorization_binding(
    authorization: AuthorizationReceipt,
    bundle: AdmittedCollectionBundle,
    call_side: str,
) -> None:
    """Authorization action/slot/subject must bind exactly this admitted collection and side."""
    check_purpose_and_side(bundle, call_side)
    spec = action_spec_for_side(call_side)
    if (authorization.action, authorization.dag_slot) != (spec.action, spec.dag_slot):
        raise _fail("authorization_action_mismatch")
    subject = authorization.subject
    if type(subject) is not ProviderCallTarget:
        raise _fail("authorization_subject_kind_mismatch")
    admitted = bundle.admitted
    pairs = (
        ("admitted_collection_locator", subject.admitted_collection_locator, bundle.locator),
        ("call_side", subject.call_side, call_side),
        ("canonical_query_digest", subject.canonical_query_digest, admitted.canonical_query_digest),
        ("registry_snapshot_locator", subject.registry_snapshot_locator, admitted.registry_snapshot_locator),
        ("tenant_ref", subject.tenant_ref, admitted.tenant_ref),
        ("binding_ref", subject.binding_ref, admitted.binding_ref),
        ("account_ref", subject.account_ref, admitted.account_ref),
        ("resource_scope_ref", subject.resource_scope_ref, admitted.resource_scope_ref),
        (
            "delegation_context_locator",
            subject.delegation_context_locator,
            admitted.purpose_prerequisite_locators.delegation_context_locator,
        ),
    )
    for name, actual, expected in pairs:
        if actual != expected:
            raise _fail(f"authorization_subject_{name}_mismatch")


def check_call_binding(
    call: AdmittedProviderCall,
    bundle: AdmittedCollectionBundle,
    *,
    reservation_locator: ArtifactLocator,
    authorization: AuthorizationReceipt,
    record_subject_jcs: bytes,
) -> None:
    """The in-flight call must equal the admission, the reservation and the authorization."""
    admitted = bundle.admitted
    pairs = (
        ("admitted_collection", call.admitted_collection_locator, bundle.locator),
        ("driver_id", call.driver_id, admitted.driver_id),
        ("driver_contract_digest", call.driver_contract_digest, admitted.driver_contract_digest),
        ("canonical_query", call.canonical_query, admitted.canonical_query_contract),
        ("reservation_locator", call.reservation_locator, reservation_locator),
        ("reservation_subject", record_subject_jcs, canonicalize_jcs(authorization.subject.to_dict())),
    )
    for name, actual, expected in pairs:
        if actual != expected:
            raise _fail(f"call_{name}_mismatch")
    check_authorization_binding(authorization, bundle, call.call_side)


def _clock_bounds(clock_state: object, selection: ResolvedGate3SelectionState) -> ClockBounds:
    if type(clock_state) is not ResolvedClockState:
        raise _fail("invalid_clock_state")
    attestation = clock_state.attestation
    limit = selection.maximum_clock_uncertainty_ms
    if clock_state.configured_max_uncertainty_ms > limit or attestation.uncertainty_ms > limit:
        raise _fail("gate3_clock_uncertainty_exceeded")
    try:
        lower, upper = attestation.verify_freshness(
            configured_max_uncertainty_ms=clock_state.configured_max_uncertainty_ms
        )
    except ClosedValidationError:
        raise _fail("clock_freshness_failed") from None
    now_us = parse_timestamp_utc_micros(attestation.now_utc, field_name="clock.now_utc")
    return ClockBounds(lower, upper, now_us)


def _check_monotonic(bounds: ClockBounds, inputs: FreshnessInputs) -> None:
    prev_lower, prev_now = inputs.previous_lower_us, inputs.previous_now_us
    if prev_lower is not None and bounds.lower_us < prev_lower:
        raise _fail("clock_lower_bound_regressed")
    if prev_now is not None and bounds.now_us < prev_now:
        raise _fail("clock_now_regressed")


def _check_selection_identity(inputs: FreshnessInputs) -> None:
    sel, admitted = inputs.selection, inputs.bundle.admitted
    rmc = inputs.bundle.registry_snapshot.resource_mapping_contract_digest
    pairs = [
        ("gate3_selection_superseded", sel.locator, inputs.expected_selection_locator),
        ("invalid_gate3_selection_role", sel.selection_role, inputs.expected_role),
        ("gate3_driver_contract_mismatch", sel.candidate_driver_contract_digest, admitted.driver_contract_digest),
        ("gate3_canonical_query_mismatch", sel.canonical_query_digest, admitted.canonical_query_digest),
        ("gate3_schema_bundle_mismatch", sel.schema_bundle_digest, compute_schema_bundle_digest()),
        ("gate3_resource_mapping_mismatch", sel.resource_mapping_contract_digest, rmc),
        ("gate3_scope_mismatch", sel.authorized_certification_scope, admitted.resource_scope_ref),
    ]
    if inputs.pinned_fingerprint_digest is not None:
        pairs.append(
            ("gate3_fingerprint_changed", sel.certification_fingerprint_digest, inputs.pinned_fingerprint_digest)
        )
    for code, actual, expected in pairs:
        if actual != expected:
            raise _fail(code)


def _ts_us(value: str, name: str) -> int:
    return parse_timestamp_utc_micros(value, field_name=name, allow_whole_seconds=True)


def _check_selection_window(sel: ResolvedGate3SelectionState, bounds: ClockBounds) -> None:
    revalidated = _ts_us(sel.revalidated_at_utc, "gate3.revalidated_at_utc")
    valid_until = _ts_us(sel.valid_until_utc, "gate3.valid_until_utc")
    if bounds.lower_us < revalidated:
        raise _fail("gate3_selection_not_yet_valid")
    if bounds.upper_us > valid_until:
        raise _fail("expired_gate3_selection")
    if bounds.upper_us + sel.maximum_provider_dispatch_deadline_seconds * _US_PER_S > valid_until:
        raise _fail("gate3_dispatch_deadline_exceeds_validity")


def _check_authorization_window(
    authorization: AuthorizationReceipt, bounds: ClockBounds, deadline_seconds: int
) -> None:
    issued = _ts_us(authorization.issued_at_utc, "authorization.issued_at_utc")
    valid_until = _ts_us(authorization.valid_until_utc, "authorization.valid_until_utc")
    if bounds.lower_us < issued:
        raise _fail("authorization_not_yet_valid")
    if bounds.upper_us >= valid_until:
        raise _fail("authorization_expired")
    if bounds.upper_us + deadline_seconds * _US_PER_S >= valid_until:
        raise _fail("authorization_dispatch_deadline_exceeds_validity")


def check_freshness(inputs: FreshnessInputs) -> ClockBounds:
    """Run the shared first/second check; return the authenticated clock bounds on success."""
    if type(inputs.selection) is not ResolvedGate3SelectionState:
        raise _fail("invalid_selection_state")
    bounds = _clock_bounds(inputs.clock_state, inputs.selection)
    _check_monotonic(bounds, inputs)
    _check_selection_identity(inputs)
    _check_selection_window(inputs.selection, bounds)
    _check_authorization_window(
        inputs.authorization, bounds, inputs.selection.maximum_provider_dispatch_deadline_seconds
    )
    return bounds


__all__ = [
    "CheckFailure",
    "ClockBounds",
    "FreshnessInputs",
    "action_spec_for_side",
    "check_authorization_binding",
    "check_call_binding",
    "check_freshness",
    "check_purpose_and_side",
    "expected_selection",
]
