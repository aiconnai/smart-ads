"""Live lifecycle over fakes: reservation, second check after credential, dispatch, finalize.

No real network, credential, wall clock or environment variable is used anywhere in this module.
"""
from __future__ import annotations

import asyncio
import json
import traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Event

import pytest

from smart_ads.application.collection import PurposeEntrypointMismatchError
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    EffectProof,
    ExecutionReceipt,
    verify_four_record_effect_proof,
)
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.ports.provider import ExternalIOCounters, ProviderPort

from tests.provider_runtime._fakes import SECRET, StaticAuthorizations, StaticBundles
from tests.provider_runtime._world import (
    HEAD0,
    HEAD1,
    RUN_LOC,
    T_EXEC,
    T_FIN,
    T_RES,
    build_world,
    make_authorization,
    make_bundle,
    make_clock,
    ts6,
    us,
)
from tools.provider_runtime.executor import (
    NOT_INSTALLED,
    LiveProviderExecutor,
    create_live_provider_executor,
    execute_live_call,
)
from tools.provider_runtime.ports import (
    AmbiguousExternalEffectError,
    AuthorityHead,
    FinalizationError,
    PreDispatchFreshnessError,
    RecoveryBlockedError,
    ReservationBindingError,
    ReservationConflictError,
    ReservationRefusedError,
    ReservationUnavailableError,
)
from tools.provider_runtime.reservation_ledger import ReservationKey
from tools.provider_runtime.reservation_service import LiveReservationService

PRE = "pre_dispatch_freshness_failure"
AMB = "ambiguous_external_effect"
_, GATE3 = make_bundle("operational_read")
OTHER_SELECTION = ArtifactLocator.from_digest("smart_ads/gate3_selection_receipt/v1", "sha256:" + "9" * 64)


def _flow(world):
    loc = world.reserve()
    result = execute_live_call(
        executor=world.executor, bundle=world.bundle, call_side=world.call_side,
        reservation_locator=loc, inventory_port=world.inventory(),
    )
    return loc, result


def _text(exc: BaseException) -> str:
    return "".join(traceback.format_exception(exc)) + str(exc) + repr(exc) + repr(vars(exc))


def _clocks(second, third=None):
    return (
        make_clock(T_RES, att_id="clock:res-1"),
        second,
        make_clock(T_FIN, att_id="clock:fin-1") if third is None else third,
    )


def _key(world) -> ReservationKey:
    auth = world.authorization
    return ReservationKey(auth.locator().content_digest, auth.single_use_nonce)


def _assert_no_second_dispatch(world, loc, *, builds: int, reason: str) -> None:
    with pytest.raises(ReservationUnavailableError) as err:
        world.executor.fetch_observations(world.call_for(loc))
    assert err.value.reason_code == reason and err.value.counters.is_zero
    assert world.transport.builds == builds


# ------------------------------------------------------------------ success

def test_success_consumes_once_and_forms_a_verifiable_four_record_effect_proof(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db")
    loc, (outcome, finalized) = _flow(world)
    assert outcome.completeness.status == "complete"
    assert outcome.io_counters == ExternalIOCounters(1, 1, 1, 1)
    transport = world.transport
    assert (transport.builds, transport.fetches, transport.closes, transport.deadlines) == (1, 1, 1, [60])
    assert transport.saw_secret and world.credentials.lookups == 1
    assert world.credentials.issued[0].zeroized and world.credentials.issued[0].secret is None
    row = world.ledger.get(loc)
    assert (row.state, row.phase, row.in_doubt_reason) == ("consumed", 3, None)
    assert [call[2] for call in world.selection.calls] == [False, False]
    stored = world.ledger.get_consumption(row.key)
    execution = ExecutionReceipt.from_dict(json.loads(stored.execution_json))
    consumption = AuthorizationConsumptionRecord.from_dict(json.loads(stored.consumption_json))
    assert execution.locator() == finalized.execution_locator
    assert consumption.locator() == finalized.consumption_locator
    assert execution.action_result_locator == outcome.result_locator
    proof = EffectProof(
        effect_proof_id="effect-proof-001", migration_run_context_locator=RUN_LOC,
        action=row.authorization.action, dag_slot=row.authorization.dag_slot,
        authorization_locator=row.authorization.locator(), reservation_locator=row.reservation_locator,
        execution_locator=finalized.execution_locator, consumption_locator=finalized.consumption_locator,
        action_result_locator=outcome.result_locator, verified_at_utc=ts6(T_FIN + 1_000_000),
    )
    verify_four_record_effect_proof(
        effect_proof=proof, authorization=row.authorization, reservation=row.record,
        execution=execution, consumption=consumption, expected_action=row.authorization.action,
        expected_dag_slot=row.authorization.dag_slot, expected_result_type="smart_ads/collection_result/v1",
    )


def test_reuse_after_consumed_is_rejected_for_reservation_and_dispatch(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db")
    loc, _ = _flow(world)
    with pytest.raises(ReservationRefusedError) as conflict:
        world.reserve()
    assert conflict.value.reason_code == "reservation_conflict" and conflict.value.counters.is_zero
    _assert_no_second_dispatch(world, loc, builds=1, reason="reservation_terminal")
    assert world.credentials.lookups == 1 and world.transport.fetches == 1


@pytest.mark.parametrize("side", ["candidate", "reference"])
def test_live_verification_7b_sides_each_get_their_own_reservation(tmp_path: Path, side: str) -> None:
    world = build_world(tmp_path / "l.db", purpose="live_verification_7b", call_side=side)
    loc, (outcome, _) = _flow(world)
    assert outcome.result.call_side == side
    assert world.ledger.get(loc).state == "consumed"


def test_authority_head_moved_since_reservation_forces_a_full_key_recheck(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db", heads=(HEAD0, HEAD1))
    loc, _ = _flow(world)
    assert [call[2] for call in world.selection.calls] == [False, True]
    assert world.ledger.get(loc).state == "consumed"


def test_signed_envelopes_round_trip_through_the_ledger(tmp_path: Path) -> None:
    import subprocess

    from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES
    from tests.unit import test_application_and_ports as app
    from tools.governance import p1 as gov_p1

    priv = tmp_path / "signer.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(priv)], check=True, capture_output=True)
    pub = gov_p1.raw_public_key_from_pem(priv)
    signer = app.Ed25519TestSignerPort(
        private_key_pem=priv, key_id=gov_p1.key_id_for(pub),
        key_registry_locator=ArtifactLocator.from_digest("smart_ads/key_authorization_registry/v1", "sha256:" + "9" * 64),
    )
    world = build_world(tmp_path / "l.db")
    world.service._signer = signer  # noqa: SLF001 - inject signer into the already wired fakes
    world.executor._signer = signer  # noqa: SLF001
    loc, _ = _flow(world)
    row = world.ledger.get(loc)
    assert row.record.integrity is not None and row.record.integrity.is_signed
    gov_p1.verify_envelope(
        row.record.to_dict(), ADR_P1_DOMAIN_PREFIXES["smart_ads/authorization_reservation_record/v1"], pub
    )
    stored = world.ledger.get_consumption(row.key)
    assert ExecutionReceipt.from_dict(json.loads(stored.execution_json), require_signed=True).integrity.is_signed
    assert [schema for schema, _ in signer.calls] == [
        "smart_ads/authorization_reservation_record/v1", "smart_ads/execution_receipt/v1",
        "smart_ads/authorization_consumption_record/v1",
    ]


# ------------------------------------------------------ first check (pre-reservation)

FIRST_CHECK_CASES = [
    ("deadline", {"clocks": (make_clock(us("2026-11-11T15:09:30Z")),)}, "gate3_dispatch_deadline_exceeds_validity"),
    ("expired", {"clocks": (make_clock(us("2026-11-11T15:10:30Z")),)}, "expired_gate3_selection"),
    ("uncertainty", {"clocks": (make_clock(T_RES, uncertainty_ms=1001, configured=1001),)}, "gate3_clock_uncertainty_exceeded"),
    ("auth_deadline", {"auth_valid_until": "2026-11-11T15:00:30Z"}, "authorization_dispatch_deadline_exceeds_validity"),
    ("auth_expired", {"auth_valid_until": "2026-11-11T15:00:10Z"}, "authorization_expired"),
    ("superseded", {"selections": (replace(GATE3, locator=OTHER_SELECTION),)}, "gate3_selection_superseded"),
    ("stale_selection", {"selections": (replace(GATE3, revalidated_at_utc="2026-11-11T14:40:00Z",
                                                valid_until_utc="2026-11-11T14:55:00Z"),)}, "expired_gate3_selection"),
    ("resolver_error", {"selections": (RuntimeError(SECRET),)}, "selection_failed"),
    ("clock_error", {"clocks": (RuntimeError(SECRET),)}, "clock_failed"),
    ("bad_head", {"heads": (object(),)}, "invalid_authority_head"),
]


@pytest.mark.parametrize(("label", "kwargs", "code"), FIRST_CHECK_CASES, ids=[c[0] for c in FIRST_CHECK_CASES])
def test_first_check_failure_leaves_reservation_credential_transport_and_counters_at_zero(
    tmp_path: Path, label: str, kwargs: dict, code: str
) -> None:
    world = build_world(tmp_path / "l.db", **kwargs)
    with pytest.raises(ReservationRefusedError) as err:
        world.reserve()
    assert err.value.reason_code == code and err.value.counters.is_zero
    assert SECRET not in _text(err.value)
    assert world.ledger.get_by_key(_key(world)) is None
    assert (world.credentials.lookups, world.transport.builds, world.transport.fetches) == (0, 0, 0)


def test_reservation_refusals_for_authorization_binding_and_arguments(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db")
    bundle_7b, _ = make_bundle("live_verification_7b")
    wrong = make_authorization(bundle_7b, "candidate")
    common = dict(ledger=world.ledger, clock_port=world.clock, selection_port=world.selection, authority_port=world.authority)
    cases = [
        (StaticBundles(world.bundle), StaticAuthorizations(operational=wrong), "authorization_action_mismatch"),
        (StaticBundles(), StaticAuthorizations(operational=world.authorization), "admitted_collection_failed"),
    ]
    for bundles, auths, code in cases:
        service = LiveReservationService(bundles=bundles, authorizations=auths, **common)
        with pytest.raises(ReservationRefusedError) as err:
            service.reserve_admitted_call(admitted_collection_locator=world.bundle.locator, call_side="operational")
        assert err.value.reason_code == code and err.value.counters.is_zero
    with pytest.raises(ReservationRefusedError) as bad:
        world.service.reserve_admitted_call(admitted_collection_locator=world.bundle.locator, call_side=3)  # type: ignore[arg-type]
    assert bad.value.reason_code == "invalid_reservation_arguments"
    assert world.ledger.get_by_key(_key(world)) is None and world.credentials.lookups == 0


# ----------------------------------------------- second check (after credential, before I/O)

def _heads_fork():
    return (HEAD0, AuthorityHead(epoch=HEAD0.epoch, digest="sha256:" + "c" * 64))


SECOND_CHECK_CASES = [
    ("deadline", {"clocks": _clocks(make_clock(us("2026-11-11T15:09:30Z"), att_id="clock:exec-1"))}, "gate3_dispatch_deadline_exceeds_validity"),
    ("expired", {"clocks": _clocks(make_clock(us("2026-11-11T15:10:30Z"), att_id="clock:exec-1"))}, "expired_gate3_selection"),
    ("uncertainty", {"clocks": _clocks(make_clock(T_EXEC, uncertainty_ms=1001, configured=1001, att_id="clock:exec-1"))}, "gate3_clock_uncertainty_exceeded"),
    ("clock_regressed", {"clocks": _clocks(make_clock(T_RES - 2_000_000, att_id="clock:exec-1"))}, "clock_lower_bound_regressed"),
    ("clock_unavailable", {"clocks": _clocks(RuntimeError(SECRET))}, "clock_unavailable"),
    ("auth_expires_before_dispatch", {"auth_valid_until": "2026-11-11T15:01:15Z"}, "authorization_dispatch_deadline_exceeds_validity"),
    ("auth_expired_after_materialization", {"auth_valid_until": "2026-11-11T15:01:15Z",
     "clocks": _clocks(make_clock(us("2026-11-11T15:01:16Z"), att_id="clock:exec-1"))}, "authorization_expired"),
    ("superseded", {"selections": (GATE3, replace(GATE3, locator=OTHER_SELECTION))}, "gate3_selection_superseded"),
    ("fingerprint_changed", {"selections": (GATE3, replace(GATE3, certification_fingerprint_digest="sha256:" + "0" * 64))}, "gate3_fingerprint_changed"),
    ("resolver_error", {"selections": (GATE3, RuntimeError(SECRET))}, "selection_resolution_failed"),
    ("head_rollback", {"heads": (HEAD1, HEAD0)}, "authority_head_rollback_or_fork"),
    ("head_fork", {"heads": _heads_fork()}, "authority_head_rollback_or_fork"),
    ("head_unavailable", {"heads": (HEAD0, RuntimeError(SECRET))}, "authority_head_unavailable"),
]


@pytest.mark.parametrize(("label", "kwargs", "code"), SECOND_CHECK_CASES, ids=[c[0] for c in SECOND_CHECK_CASES])
def test_second_check_failure_is_terminal_in_doubt_with_zero_transport_socket_and_rpc(
    tmp_path: Path, label: str, kwargs: dict, code: str
) -> None:
    world = build_world(tmp_path / "l.db", **kwargs)
    loc = world.reserve()
    assert world.ledger.get(loc).state == "reserved"
    with pytest.raises(PreDispatchFreshnessError) as err:
        world.executor.fetch_observations(world.call_for(loc))
    assert err.value.reason_code == code
    assert err.value.counters == ExternalIOCounters(
        credential_lookups=1, token_decryptions=1, socket_creations=0, provider_rpc_calls=0
    )
    assert SECRET not in _text(err.value)
    transport = world.transport
    assert (transport.builds, transport.fetches, transport.closes) == (0, 0, 0)
    assert world.credentials.lookups == 1 and world.credentials.issued[0].zeroized
    row = world.ledger.get(loc)
    assert (row.state, row.in_doubt_reason, row.failure_code, row.phase) == ("in_doubt", PRE, code, 2)
    _assert_no_second_dispatch(world, loc, builds=0, reason="reservation_terminal")
    with pytest.raises(ReservationConflictError):  # the same pair is never released or reused
        world.ledger.reserve(record=row.record, authorization=row.authorization, facts=row.facts)


def test_first_check_failure_costs_nothing_but_second_check_failure_costs_one_reservation_and_lookup(tmp_path: Path) -> None:
    late = make_clock(us("2026-11-11T15:09:30Z"), att_id="clock:late-1")
    first = build_world(tmp_path / "first.db", clocks=(late,))
    with pytest.raises(ReservationRefusedError) as one:
        first.reserve()
    second = build_world(tmp_path / "second.db", clocks=_clocks(late))
    loc = second.reserve()
    with pytest.raises(PreDispatchFreshnessError) as two:
        second.executor.fetch_observations(second.call_for(loc))
    assert one.value.counters.is_zero and first.credentials.lookups == 0
    assert first.ledger.get_by_key(_key(first)) is None
    assert second.credentials.lookups == 1 and second.ledger.get(loc).state == "in_doubt"
    assert (two.value.counters.socket_creations, two.value.counters.provider_rpc_calls) == (0, 0)
    assert (second.transport.builds, second.transport.fetches) == (0, 0)


def test_credential_materialization_failure_is_a_pre_dispatch_terminal_state(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db", credentials_fail=True)
    loc = world.reserve()
    with pytest.raises(PreDispatchFreshnessError) as err:
        world.executor.fetch_observations(world.call_for(loc))
    assert err.value.reason_code == "credential_materialization_failed"
    assert err.value.counters.is_zero and SECRET not in _text(err.value)
    row = world.ledger.get(loc)
    assert (row.state, row.in_doubt_reason, row.phase) == ("in_doubt", PRE, 1)
    assert (world.transport.builds, world.transport.fetches) == (0, 0)


def test_a_new_authorization_and_nonce_is_independent_of_an_in_doubt_pair(tmp_path: Path) -> None:
    db = tmp_path / "l.db"
    failed = build_world(db, clocks=_clocks(make_clock(us("2026-11-11T15:09:30Z"), att_id="clock:exec-1")))
    old = failed.reserve()
    with pytest.raises(PreDispatchFreshnessError):
        failed.executor.fetch_observations(failed.call_for(old))
    fresh = build_world(db, nonce="nonce-0002")
    new, (outcome, _) = _flow(fresh)
    assert outcome.completeness.status == "complete" and fresh.ledger.get(new).state == "consumed"
    assert fresh.ledger.get(old).state == "in_doubt"


# ---------------------------------------------------------- ambiguity after dispatch

AMBIGUITY_CASES = [
    ("raise_on_build", "transport_build_failed", (1, 0, 0)),
    ("raise_on_fetch", "transport_fetch_failed", (1, 1, 1)),
    ("bad_batch", "invalid_provider_batch", (1, 1, 1)),
    ("network_down", "transport_network_failure", (1, 1, 1)),
]


@pytest.mark.parametrize(("mode", "code", "counts"), AMBIGUITY_CASES, ids=[c[0] for c in AMBIGUITY_CASES])
def test_failure_after_dispatch_is_ambiguous_in_doubt_and_never_retried(tmp_path: Path, mode: str, code: str, counts: tuple) -> None:
    world = build_world(tmp_path / "l.db", transport_mode=mode)
    loc = world.reserve()
    with pytest.raises(AmbiguousExternalEffectError) as err:
        world.executor.fetch_observations(world.call_for(loc))
    assert err.value.reason_code == code
    assert (err.value.counters.credential_lookups, err.value.counters.token_decryptions) == (1, 1)
    assert SECRET not in _text(err.value)
    transport = world.transport
    assert (transport.builds, transport.fetches, transport.closes) == counts
    assert world.credentials.issued[0].zeroized
    row = world.ledger.get(loc)
    assert (row.state, row.in_doubt_reason, row.failure_code, row.phase) == ("in_doubt", AMB, code, 2)
    _assert_no_second_dispatch(world, loc, builds=counts[0], reason="reservation_terminal")
    assert transport.fetches == counts[1]
    with pytest.raises(ReservationRefusedError):
        world.reserve()


# ---------------------------------------------------------------- binding failures

def test_binding_failures_change_no_state_and_the_correct_call_still_runs(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db")
    loc = world.reserve()
    call = world.call_for(loc)
    unknown_adm = ArtifactLocator.from_digest("smart_ads/admitted_collection/v1", "sha256:" + "7" * 64)
    bad_calls = [
        (replace(call, driver_contract_digest="sha256:" + "0" * 64), "call_driver_contract_digest_mismatch"),
        (replace(call, driver_id="other_driver"), "call_driver_id_mismatch"),
        (replace(call, call_side="candidate"), "call_side_not_permitted_for_purpose"),
        (replace(call, admitted_collection_locator=unknown_adm, admitted_collection_digest=unknown_adm.content_digest),
         "admitted_collection_unresolved"),
        (object(), "invalid_call"),
    ]
    for bad, code in bad_calls:
        with pytest.raises(ReservationBindingError) as err:
            world.executor.fetch_observations(bad)  # type: ignore[arg-type]
        assert err.value.reason_code == code and err.value.counters.is_zero
        row = world.ledger.get(loc)
        assert (row.state, row.phase) == ("reserved", 0)
    assert world.credentials.lookups == 0 and world.transport.builds == 0
    ghost = ArtifactLocator.from_digest("smart_ads/authorization_reservation_record/v1", "sha256:" + "9" * 64)
    with pytest.raises(ReservationUnavailableError) as unknown:
        world.executor.fetch_observations(world.call_for(ghost))
    assert unknown.value.reason_code == "reservation_unknown"
    outcome, _ = execute_live_call(
        executor=world.executor, bundle=world.bundle, call_side="operational",
        reservation_locator=loc, inventory_port=world.inventory(),
    )
    assert outcome.completeness.status == "complete"


# -------------------------------------------------------------- finalization / expiry

def test_expiry_during_the_call_settles_in_doubt_instead_of_forging_a_chain(tmp_path: Path) -> None:
    late = make_clock(us("2026-11-11T15:03:01Z"), att_id="clock:fin-1")
    world = build_world(tmp_path / "l.db", auth_valid_until="2026-11-11T15:03:00Z",
                        clocks=_clocks(make_clock(T_EXEC, att_id="clock:exec-1"), late))
    with pytest.raises(FinalizationError) as err:
        _flow(world)
    assert err.value.reason_code == "authorization_expired_before_finalization"
    row = world.ledger.get_by_key(_key(world))
    assert (row.state, row.in_doubt_reason, row.phase) == ("in_doubt", AMB, 3)
    assert world.ledger.get_consumption(row.key) is None and world.transport.fetches == 1


def test_finalization_clock_regression_settles_in_doubt(tmp_path: Path) -> None:
    early = make_clock(T_RES - 5_000_000, att_id="clock:fin-1")
    world = build_world(tmp_path / "l.db", clocks=_clocks(make_clock(T_EXEC, att_id="clock:exec-1"), early))
    with pytest.raises(FinalizationError) as err:
        _flow(world)
    assert err.value.reason_code == "clock_now_regressed"
    assert world.ledger.get_by_key(_key(world)).state == "in_doubt"


@pytest.mark.parametrize(("now_us", "uncertainty", "reason"), [
    (T_RES + 1_000_000, 500, "clock_now_regressed"),
    (T_EXEC + 100_000, 601, "clock_lower_bound_regressed"),
])
def test_finalization_compares_against_dispatch_clock(
    tmp_path: Path, now_us: int, uncertainty: int, reason: str,
) -> None:
    final = make_clock(now_us, uncertainty_ms=uncertainty, att_id="clock:fin-1")
    world = build_world(tmp_path / "l.db", clocks=_clocks(make_clock(T_EXEC), final))
    with pytest.raises(FinalizationError) as err:
        _flow(world)
    assert err.value.reason_code == reason
    row = world.ledger.get_by_key(_key(world))
    assert (row.state, row.in_doubt_reason, row.failure_code) == ("in_doubt", AMB, reason)
    assert world.ledger.get_consumption(row.key) is None and world.transport.fetches == 1


def test_equal_dispatch_and_final_clock_bounds_are_accepted(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db", clocks=_clocks(make_clock(T_EXEC), make_clock(T_EXEC, att_id="clock:fin-1")))
    loc, (_, finalized) = _flow(world)
    assert finalized.executed_at_utc == ts6(T_EXEC)
    assert world.ledger.get(loc).state == "consumed"


@pytest.mark.parametrize("point", ["executor.after_dispatch_marked", "executor.after_response_marked"])
def test_invalid_duplicate_cannot_abandon_active_call(tmp_path: Path, point: str) -> None:
    paused, resume = Event(), Event()

    def pause(here: str) -> None:
        if here == point:
            paused.set()
            assert resume.wait(timeout=30)

    winner = build_world(tmp_path / "l.db", fault_hook=pause)
    duplicate = build_world(tmp_path / "l.db")
    loc = winner.reserve()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            execute_live_call, executor=winner.executor, bundle=winner.bundle, call_side=winner.call_side,
            reservation_locator=loc, inventory_port=winner.inventory(),
        )
        try:
            assert paused.wait(timeout=30)
            before = duplicate.ledger.get(loc)
            with pytest.raises(PurposeEntrypointMismatchError):
                execute_live_call(
                    executor=duplicate.executor, bundle=duplicate.bundle, call_side="candidate",
                    reservation_locator=loc, inventory_port=duplicate.inventory(),
                )
            assert duplicate.ledger.get(loc) == before
        finally:
            resume.set()
        outcome, _ = future.result(timeout=30)
    assert outcome.completeness.status == "complete"
    row = winner.ledger.get(loc)
    assert row.state == "consumed" and winner.ledger.get_consumption(row.key) is not None
    assert (winner.transport.fetches, duplicate.transport.fetches) == (1, 0)


@pytest.mark.parametrize(("point", "phase"), [
    ("ledger.response_received.before_commit", 2),
    ("ledger.response_received.after_commit", 3),
])
def test_response_recording_error_quarantines_only_the_owner(tmp_path: Path, point: str, phase: int) -> None:
    def fail(here: str) -> None:
        if here == point:
            raise OSError("response storage error")

    world = build_world(tmp_path / "l.db", fault_hook=fail)
    with pytest.raises(OSError, match="response storage error"):
        _flow(world)
    row = world.ledger.get_by_key(_key(world))
    assert (row.phase, row.state, row.failure_code) == (phase, "in_doubt", "response_recording_failed")
    assert row.dispatch_now_us == (T_EXEC if phase == 3 else None)
    assert world.ledger.get_consumption(row.key) is None and world.transport.fetches == 1


def test_result_production_failure_after_response_settles_in_doubt(tmp_path: Path) -> None:
    class Boom:
        def resolve_expected_inventory(self, **_: object) -> None:
            raise RuntimeError(SECRET)

    world = build_world(tmp_path / "l.db")
    loc = world.reserve()
    with pytest.raises(RuntimeError):
        execute_live_call(executor=world.executor, bundle=world.bundle, call_side="operational",
                          reservation_locator=loc, inventory_port=Boom())
    row = world.ledger.get(loc)
    assert (row.state, row.in_doubt_reason, row.failure_code) == ("in_doubt", AMB, "result_production_failed")
    assert world.transport.fetches == 1


def test_failure_before_any_dispatch_leaves_the_reservation_untouched(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db")
    loc = world.reserve()
    from smart_ads.contracts.scalars import ClosedValidationError

    with pytest.raises(ClosedValidationError):
        execute_live_call(executor=world.executor, bundle=world.bundle, call_side="operational",
                          reservation_locator=loc, inventory_port=object())  # type: ignore[arg-type]
    assert (world.ledger.get(loc).state, world.ledger.get(loc).phase) == ("reserved", 0)
    outcome, _ = execute_live_call(executor=world.executor, bundle=world.bundle, call_side="operational",
                                   reservation_locator=loc, inventory_port=world.inventory())
    assert outcome.completeness.status == "complete" and world.transport.fetches == 1


def test_recovery_is_blocked_while_an_executor_holds_its_lease(tmp_path: Path) -> None:
    holder: dict = {}
    seen: list[str] = []

    def hook(point: str) -> None:
        if point == "executor.after_credential":
            try:
                holder["world"].ledger.recover()
            except RecoveryBlockedError:
                seen.append("blocked")

    world = build_world(tmp_path / "l.db", fault_hook=hook)
    holder["world"] = world
    loc, _ = _flow(world)
    assert seen == ["blocked"] and world.ledger.get(loc).state == "consumed"


# ------------------------------------------------------------------- NOT_INSTALLED

def _ports(world) -> dict:
    return dict(
        ledger=world.ledger, bundles=StaticBundles(world.bundle), clock_port=world.clock,
        selection_port=world.selection, authority_port=world.authority,
        credential_port=world.credentials, transport_factory=world.transport,
    )


def test_factory_returns_not_installed_unless_every_trusted_port_is_injected(tmp_path: Path) -> None:
    world = build_world(tmp_path / "l.db")
    assert create_live_provider_executor() is NOT_INSTALLED and not NOT_INSTALLED
    ports = _ports(world)
    built = create_live_provider_executor(**ports)
    assert isinstance(built, LiveProviderExecutor) and isinstance(built, ProviderPort)
    for name in ports:
        assert create_live_provider_executor(**{**ports, name: None}) is NOT_INSTALLED
        assert create_live_provider_executor(**{**ports, name: object()}) is NOT_INSTALLED
    assert create_live_provider_executor(**ports, signer_port=object()) is NOT_INSTALLED  # type: ignore[arg-type]

def test_expiry_while_committing_dispatch_intent_prevents_transport(tmp_path: Path) -> None:
    def expire_after_wait(point: str) -> None:
        if point == "executor.after_dispatch_marked":
            world.clock.get_authenticated_clock = lambda: make_clock(
                us("2026-11-11T15:10:30Z"), att_id="clock:late-1"
            )

    world = build_world(tmp_path / "expiry.db", fault_hook=expire_after_wait)
    loc = world.reserve()
    with pytest.raises(PreDispatchFreshnessError, match="expired_gate3_selection"):
        world.executor.fetch_observations(world.call_for(loc))
    assert world.transport.builds == world.transport.fetches == 0
    assert world.ledger.get(loc).state == "in_doubt"
    assert world.credentials.issued[0].zeroized


def test_signer_unavailable_after_response_quarantines_reservation(tmp_path: Path) -> None:
    class BrokenSigner:
        def sign_and_store(self, *args, **kwargs):
            raise RuntimeError(SECRET)

    world = build_world(tmp_path / "signer.db")
    loc = world.reserve()
    world.executor._signer = BrokenSigner()
    with pytest.raises(FinalizationError) as error:
        execute_live_call(executor=world.executor, bundle=world.bundle, call_side=world.call_side,
                          reservation_locator=loc, inventory_port=world.inventory())
    assert SECRET not in str(error.value)
    assert world.ledger.get(loc).state == "in_doubt"
    assert world.transport.fetches == 1


def test_reject_consumption_from_another_reservation(tmp_path: Path) -> None:
    from tools.provider_runtime.ports import LedgerTransitionError

    first = build_world(tmp_path / "first.db")
    loc, _ = _flow(first)
    records = first.ledger.get_consumption(first.ledger.get(loc).key)
    other = build_world(tmp_path / "other.db", nonce="nonce-0002")
    target = other.reserve()
    other.executor.fetch_observations(other.call_for(target))
    key = other.ledger.get(target).key
    with pytest.raises(LedgerTransitionError, match="invalid_consumption_chain"):
        other.ledger.finalize_consumed(
            key, execution_json=records.execution_json, consumption_json=records.consumption_json
        )
    assert other.ledger.get_consumption(key) is None
    assert other.ledger.get(target).state == "reserved"


def test_authority_reader_refreshes_the_atomic_pair_on_each_call() -> None:
    from tools.provider_runtime.ports import AuthorityHeadReader, AuthorityHeadPort

    observations = iter([(HEAD0.epoch, HEAD0.digest), (HEAD1.epoch, HEAD1.digest)])
    reader = AuthorityHeadReader(lambda: next(observations))
    assert isinstance(reader, AuthorityHeadPort)
    assert reader.observe_authority_head() == HEAD0
    assert reader.observe_authority_head() == HEAD1

@pytest.mark.parametrize(("method", "phase"), [("close", 2), ("zeroize", 3)])
def test_cancelled_cleanup_after_dispatch_quarantines_the_owner(tmp_path, monkeypatch, method, phase):
    from tests.provider_runtime._fakes import FakeCredential, FakeTransport

    def cancel(self):
        raise asyncio.CancelledError()

    world = build_world(tmp_path / "l.db")
    monkeypatch.setattr(FakeTransport if method == "close" else FakeCredential, method, cancel)
    with pytest.raises(asyncio.CancelledError):
        _flow(world)
    row = world.ledger.get_by_key(_key(world))
    assert (row.phase, row.state, row.in_doubt_reason) == (phase, "in_doubt", AMB)
    assert world.ledger.get_consumption(row.key) is None and world.transport.fetches == 1


def test_cancelled_cleanup_after_failed_second_check_quarantines_the_owner(tmp_path: Path, monkeypatch) -> None:
    from tests.provider_runtime._fakes import FakeCredential

    def cancel(self):
        raise asyncio.CancelledError()

    world = build_world(tmp_path / "l.db", clocks=_clocks(RuntimeError()))
    monkeypatch.setattr(FakeCredential, "zeroize", cancel)
    with pytest.raises(asyncio.CancelledError):
        _flow(world)
    row = world.ledger.get_by_key(_key(world))
    assert (row.phase, row.state, row.in_doubt_reason, row.failure_code) == (2, "in_doubt", PRE, "clock_unavailable")
    assert world.ledger.get_consumption(row.key) is None
    assert world.transport.builds == world.transport.fetches == 0
