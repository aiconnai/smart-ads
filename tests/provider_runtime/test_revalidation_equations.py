"""Gate-3 / authorization time equations, identity bindings and call bindings (pure, no I/O)."""
from __future__ import annotations

from dataclasses import replace

import pytest

from smart_ads.application.gate3_verification import _verify_freshness
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedClockState

from tests.provider_runtime._world import (
    T_EXEC,
    make_authorization,
    make_bundle,
    make_call,
    make_clock,
    us,
)
from tools.provider_runtime.revalidation import (
    CheckFailure,
    FreshnessInputs,
    check_authorization_binding,
    check_call_binding,
    check_freshness,
    expected_selection,
)

BUNDLE, GATE3 = make_bundle("operational_read")
G3_REVALIDATED = us("2026-11-11T14:55:00Z")
G3_VALID_UNTIL = us("2026-11-11T15:10:00Z")
HALF_S = 500_000


def _inputs(clock: object, *, auth=None, selection=None, **extra: object) -> FreshnessInputs:
    locator, role = expected_selection(BUNDLE)
    return FreshnessInputs(
        clock_state=clock,  # type: ignore[arg-type]
        selection=GATE3 if selection is None else selection,
        authorization=make_authorization(BUNDLE, "operational") if auth is None else auth,
        bundle=BUNDLE,
        expected_selection_locator=locator,
        expected_role=role,
        **extra,  # type: ignore[arg-type]
    )


def _code(inputs: FreshnessInputs) -> str | None:
    try:
        check_freshness(inputs)
    except CheckFailure as failure:
        return failure.code
    return None


def _upper_at(upper_us: int, **kw: object) -> ResolvedClockState:
    """Clock with ``uncertainty 500ms`` whose upper bound is exactly ``upper_us``."""
    return make_clock(upper_us - HALF_S, **kw)  # type: ignore[arg-type]


def test_gate3_dispatch_deadline_boundary_is_exact_to_the_microsecond() -> None:
    deadline_edge = G3_VALID_UNTIL - 60_000_000
    assert _code(_inputs(_upper_at(deadline_edge))) is None
    assert _code(_inputs(_upper_at(deadline_edge + 1))) == "gate3_dispatch_deadline_exceeds_validity"
    assert _code(_inputs(_upper_at(deadline_edge - 1))) is None


def test_gate3_expiry_boundary_reports_expired_not_deadline() -> None:
    assert _code(_inputs(_upper_at(G3_VALID_UNTIL + 1))) == "expired_gate3_selection"
    assert _code(_inputs(_upper_at(G3_VALID_UNTIL))) == "gate3_dispatch_deadline_exceeds_validity"


def test_gate3_not_yet_valid_lower_bound_boundary() -> None:
    early_auth = make_authorization(BUNDLE, "operational", issued="2026-11-11T14:00:00Z")
    at_edge = make_clock(G3_REVALIDATED + HALF_S)  # lower == revalidated
    assert _code(_inputs(at_edge, auth=early_auth)) is None
    before = make_clock(G3_REVALIDATED + HALF_S - 1)  # lower == revalidated - 1us
    assert _code(_inputs(before, auth=early_auth)) == "gate3_selection_not_yet_valid"


def test_authorization_window_boundaries_to_the_microsecond() -> None:
    auth = make_authorization(BUNDLE, "operational", valid_until="2026-11-11T15:05:00Z")
    auth_until = us("2026-11-11T15:05:00Z")
    assert _code(_inputs(_upper_at(auth_until - 60_000_000 - 1), auth=auth)) is None
    assert _code(_inputs(_upper_at(auth_until - 60_000_000), auth=auth)) == (
        "authorization_dispatch_deadline_exceeds_validity"
    )
    assert _code(_inputs(_upper_at(auth_until), auth=auth)) == "authorization_expired"
    issued = make_authorization(BUNDLE, "operational", issued="2026-11-11T15:00:30Z")
    assert _code(_inputs(make_clock(T_EXEC), auth=issued)) == "authorization_not_yet_valid"
    exact = make_clock(us("2026-11-11T15:00:30Z") + HALF_S)
    assert _code(_inputs(exact, auth=issued)) is None


def test_clock_uncertainty_1000ms_accepted_1001ms_rejected_both_configurations() -> None:
    assert _code(_inputs(make_clock(T_EXEC, uncertainty_ms=1000))) is None
    assert _code(_inputs(make_clock(T_EXEC, uncertainty_ms=1001, configured=1001))) == (
        "gate3_clock_uncertainty_exceeded"
    )
    assert _code(_inputs(make_clock(T_EXEC, uncertainty_ms=1001, configured=1000))) == (
        "gate3_clock_uncertainty_exceeded"
    )
    assert _code(_inputs(make_clock(T_EXEC, uncertainty_ms=10, configured=1001))) == (
        "gate3_clock_uncertainty_exceeded"
    )


def test_unauthenticated_or_malformed_clock_state_is_rejected() -> None:
    assert _code(_inputs(object())) == "invalid_clock_state"
    attestation = ClockAttestation(
        attestation_id="clock:bad-1", now_utc="2026-11-11T15:00:20.000000Z", uncertainty_ms=500,
        issued_at_utc="2026-11-11T15:00:30Z", valid_until_utc="2026-11-11T15:01:00Z", maximum_age_seconds=60,
    )
    from smart_ads.contracts.jcs import canonicalize_jcs

    state = ResolvedClockState(
        locator=ArtifactLocator.for_canonical_bytes(ClockAttestation.SCHEMA, canonicalize_jcs(attestation.to_dict())),
        attestation=attestation,
        configured_max_uncertainty_ms=1000,
    )
    assert _code(_inputs(state)) == "clock_freshness_failed"


def test_clock_must_not_regress_relative_to_the_reservation_clock() -> None:
    clock = make_clock(T_EXEC)
    lower, now = T_EXEC - HALF_S, T_EXEC
    assert _code(_inputs(clock, previous_lower_us=lower, previous_now_us=now)) is None
    assert _code(_inputs(clock, previous_lower_us=lower + 1, previous_now_us=now)) == (
        "clock_lower_bound_regressed"
    )
    assert _code(_inputs(clock, previous_lower_us=lower, previous_now_us=now + 1)) == "clock_now_regressed"


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        ({"locator": ArtifactLocator.from_digest("smart_ads/gate3_selection_receipt/v1", "sha256:" + "9" * 64)},
         "gate3_selection_superseded"),
        ({"selection_role": "certification"}, "invalid_gate3_selection_role"),
        ({"candidate_driver_contract_digest": "sha256:" + "0" * 64}, "gate3_driver_contract_mismatch"),
        ({"canonical_query_digest": "sha256:" + "0" * 64}, "gate3_canonical_query_mismatch"),
        ({"schema_bundle_digest": "sha256:" + "0" * 64}, "gate3_schema_bundle_mismatch"),
        ({"resource_mapping_contract_digest": "sha256:" + "0" * 64}, "gate3_resource_mapping_mismatch"),
        ({"authorized_certification_scope": "scope:other"}, "gate3_scope_mismatch"),
    ],
)
def test_selection_identity_mismatches_fail_with_specific_codes(override: dict, expected: str) -> None:
    assert _code(_inputs(make_clock(T_EXEC), selection=replace(GATE3, **override))) == expected


def test_fingerprint_pin_detects_a_changed_certification_fingerprint() -> None:
    clock = make_clock(T_EXEC)
    pinned = GATE3.certification_fingerprint_digest
    assert _code(_inputs(clock, pinned_fingerprint_digest=pinned)) is None
    assert _code(_inputs(clock, pinned_fingerprint_digest="sha256:" + "0" * 64)) == "gate3_fingerprint_changed"


def test_non_state_selection_is_rejected() -> None:
    assert _code(_inputs(make_clock(T_EXEC), selection=object())) == "invalid_selection_state"


@pytest.mark.parametrize("delta", [-1, 0, 1])
@pytest.mark.parametrize("edge", ["deadline", "expiry", "lower"])
def test_local_equations_agree_with_repository_verifier_at_boundaries(edge: str, delta: int) -> None:
    """Drift guard: ``check_freshness`` must accept/reject exactly like ``gate3_verification``."""
    base = {"deadline": G3_VALID_UNTIL - 60_000_000, "expiry": G3_VALID_UNTIL, "lower": G3_REVALIDATED + 2 * HALF_S}
    clock = _upper_at(base[edge] + delta)
    early_auth = make_authorization(BUNDLE, "operational", issued="2026-11-11T14:00:00Z")
    try:
        _verify_freshness(GATE3, clock.attestation, pre_dispatch_check=True)
        repo_ok = True
    except ClosedValidationError:
        repo_ok = False
    assert (_code(_inputs(clock, auth=early_auth)) is None) is repo_ok


def test_authorization_binding_rejects_wrong_action_side_purpose_and_subject_fields() -> None:
    auth = make_authorization(BUNDLE, "operational")
    check_authorization_binding(auth, BUNDLE, "operational")
    with pytest.raises(CheckFailure) as side:
        check_authorization_binding(auth, BUNDLE, "candidate")
    assert side.value.code == "call_side_not_permitted_for_purpose"
    bundle_7b, _ = make_bundle("live_verification_7b")
    candidate = make_authorization(bundle_7b, "candidate")
    check_authorization_binding(candidate, bundle_7b, "candidate")
    with pytest.raises(CheckFailure) as action:
        check_authorization_binding(candidate, bundle_7b, "reference")
    assert action.value.code == "authorization_action_mismatch"
    for field, value in (
        ("canonical_query_digest", "sha256:" + "0" * 64),
        ("tenant_ref", "tenant:other"),
        ("binding_ref", "binding:other"),
        ("resource_scope_ref", "scope:other"),
        ("account_ref", "account:other"),
    ):
        tampered = replace(auth, subject=replace(auth.subject, **{field: value}))
        with pytest.raises(CheckFailure) as err:
            check_authorization_binding(tampered, BUNDLE, "operational")
        assert err.value.code == f"authorization_subject_{field}_mismatch"
    other_adm = ArtifactLocator.from_digest("smart_ads/admitted_collection/v1", "sha256:" + "7" * 64)
    moved = replace(auth, subject=replace(auth.subject, admitted_collection_locator=other_adm))
    with pytest.raises(CheckFailure) as adm:
        check_authorization_binding(moved, BUNDLE, "operational")
    assert adm.value.code == "authorization_subject_admitted_collection_locator_mismatch"


def test_call_binding_rejects_each_divergent_field() -> None:
    from smart_ads.contracts.jcs import canonicalize_jcs

    auth = make_authorization(BUNDLE, "operational")
    res_loc = ArtifactLocator.from_digest("smart_ads/authorization_reservation_record/v1", "sha256:" + "5" * 64)
    other_loc = ArtifactLocator.from_digest("smart_ads/authorization_reservation_record/v1", "sha256:" + "6" * 64)
    subject_jcs = canonicalize_jcs(auth.subject.to_dict())

    def check(call, *, subject=subject_jcs):
        check_call_binding(call, BUNDLE, reservation_locator=res_loc, authorization=auth, record_subject_jcs=subject)

    call = make_call(BUNDLE, "operational", res_loc)
    check(call)
    for name, bad in (
        ("reservation_locator", replace(call, reservation_locator=other_loc)),
        ("driver_contract_digest", replace(call, driver_contract_digest="sha256:" + "0" * 64)),
        ("driver_id", replace(call, driver_id="other_driver")),
    ):
        with pytest.raises(CheckFailure) as err:
            check(bad)
        assert err.value.code == f"call_{name}_mismatch"
    with pytest.raises(CheckFailure) as sub:
        check(call, subject=b"{}")
    assert sub.value.code == "call_reservation_subject_mismatch"
    with pytest.raises(CheckFailure) as side:
        check(replace(call, call_side="candidate"))
    assert side.value.code == "call_side_not_permitted_for_purpose"
