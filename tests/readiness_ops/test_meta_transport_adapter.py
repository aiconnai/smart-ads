"""7B reference side through ``LiveReservationService`` + ``execute_live_call`` (no direct network bypass).

The Meta reference harness is reachable only through ``MetaReferenceTransportFactory`` installed in a
``LiveProviderExecutor``; these tests prove reservation, second-check revalidation, one-shot dispatch,
``consumed`` / ``in_doubt`` settlement and dual-side isolation over a loopback mock Graph endpoint. The
reservation row and the stored receipts, not locators or side labels, decide whether a request is sent and
whether two sides are isolated.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path
import shutil
import threading
import time
from typing import Any

import pytest

from smart_ads.contracts import ArtifactLocator, ClosedValidationError, canonicalize_jcs
from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.ports.provider import ExternalIOCounters
from smart_ads.reconciliation.bundle_executions import CANDIDATE_PROVIDER_TARGET_REF, REFERENCE_PROVIDER_TARGET_REF
from tests._signed_read import _sign_dict
from tests.provider_runtime._fakes import (
    FakeCredentials,
    FakeTransportFactory,
    ScriptedAuthority,
    ScriptedClock,
    ScriptedSelection,
    StaticAuthorizations,
    StaticBundles,
)
from tests.provider_runtime._world import HEAD0, RUN_LOC, T_EXEC, T_FIN, T_RES, make_authorization, make_bundle, make_call, make_clock, us
from tests.readiness_ops.test_pipeboard_and_meta_harness import _MockProviderServer
from tests.unit import test_application_and_ports as app
from tests.unit._bundle_7b_builders import CLICKS, IMPRESSIONS, SPEND, profile_dict
from tools.provider_runtime.executor import LiveProviderExecutor, execute_live_call
from tools.provider_runtime.ports import (
    AmbiguousExternalEffectError,
    PreDispatchFreshnessError,
    ReservationRefusedError,
    ReservationUnavailableError,
)
from tools.provider_runtime.reservation_ledger import PHASE_CLAIMED, PHASE_DISPATCH_STARTED, PHASE_RESERVED, ReservationKey, ReservationLedger
from tools.provider_runtime.reservation_service import LiveReservationService
from tools.readiness_ops import (
    Dual7BOutcome,
    Dual7BIsolationError,
    Live7BSide,
    MetaReferenceBinding,
    MetaReferenceConfig,
    MetaReferenceHarness,
    MetaReferenceTransportAdapter,
    MetaReferenceTransportFactory,
    ZeroizableCredentialHandle,
    reconcile_7b_outcomes,
    run_dual_7b_calls,
)

TOKEN = "tok-live-read-01"
ID_MAP = {"9001": app.CAMPAIGN_REF_A, "9002": app.CAMPAIGN_REF_B}
RETRIEVED_AT = "2026-11-11T15:00:20.000000Z"
KEY_REG = ArtifactLocator.from_digest("smart_ads/key_authorization_registry/v1", "sha256:" + "4" * 64)


def _graph_rows(*, clicks_a: str = "12") -> bytes:
    rows = [
        {"campaign_id": "9001", "date_start": "2026-11-10", "date_stop": "2026-11-10", "clicks": clicks_a, "impressions": "1200", "spend": "34.50"},
        {"campaign_id": "9002", "date_start": "2026-11-10", "date_stop": "2026-11-10", "clicks": "0", "impressions": "500", "spend": "0"},
    ]
    return canonicalize_jcs({"data": rows})


class _BearerMaterializer:
    """CredentialMaterializerPort issuing zeroizable bearer handles (synthetic token, loopback only)."""

    def __init__(self) -> None:
        self.issued: list[ZeroizableCredentialHandle] = []

    def materialize(self, *, tenant_ref: str, binding_ref: str, account_ref: str) -> ZeroizableCredentialHandle:
        handle = ZeroizableCredentialHandle(TOKEN.encode("ascii"))
        self.issued.append(handle)
        return handle


class _Signer:
    """EnvelopeSignerPort producing structurally complete P1 signatures (synthetic MAC, see the end-to-end test for Ed25519)."""

    def sign_and_store(self, envelope_dict: dict[str, Any], *, domain_prefix: str) -> tuple[dict[str, Any], ArtifactLocator]:
        signed = _sign_dict({k: v for k, v in envelope_dict.items() if k != "integrity"}, KEY_REG)
        return signed, ArtifactLocator.for_canonical_bytes(signed["$schema"], canonicalize_jcs(signed))


@dataclass
class _Side:
    side: Live7BSide
    ledger: ReservationLedger
    authorization: AuthorizationReceipt
    clock: ScriptedClock
    credentials: Any
    factory: Any


def _signed(auth: AuthorizationReceipt) -> AuthorizationReceipt:
    return AuthorizationReceipt.from_dict(_Signer().sign_and_store(auth.to_dict(), domain_prefix="")[0], require_signed=True)


def _authorization(bundle: Any, side: str, nonce: str, *, target: str | None = None) -> AuthorizationReceipt:
    auth = make_authorization(bundle, side, nonce=nonce)
    target = target or (CANDIDATE_PROVIDER_TARGET_REF if side == "candidate" else REFERENCE_PROVIDER_TARGET_REF)
    return _signed(replace(auth, subject=replace(auth.subject, provider_target_ref=target)))


def _side(db: Path, side: str, make_factory: Callable[[ReservationLedger], Any], credentials: Any, *, nonce: str,
          clocks: tuple[Any, ...] | None = None, reserved_auth: AuthorizationReceipt | None = None,
          service_signer: Any = _Signer(), executor_signer: Any = _Signer()) -> _Side:
    """One wired side; ``reserved_auth`` makes the reservation service resolve another receipt than the side claims."""
    bundle, gate3 = make_bundle("live_verification_7b")
    auth = _authorization(bundle, side, nonce)
    ledger = ReservationLedger(db)
    factory = make_factory(ledger)
    clock = ScriptedClock(*(clocks or (make_clock(T_RES, att_id="clock:res-1"), make_clock(T_EXEC, att_id="clock:exec-1"),
                                       make_clock(T_FIN, att_id="clock:fin-1"))))
    selection, authority, bundles = ScriptedSelection(gate3), ScriptedAuthority(HEAD0), StaticBundles(bundle)
    service = LiveReservationService(ledger=ledger, bundles=bundles, authorizations=StaticAuthorizations(**{side: reserved_auth or auth}),
                                     clock_port=clock, selection_port=selection, authority_port=authority, signer_port=service_signer)
    executor = LiveProviderExecutor(ledger=ledger, bundles=bundles, clock_port=clock, selection_port=selection, authority_port=authority,
                                    credential_port=credentials, transport_factory=factory, signer_port=executor_signer)
    inventory = app.SpyInventoryPort(app._make_expected_inventory(registry_snapshot_locator=bundle.admitted.registry_snapshot_locator))
    live = Live7BSide(side, bundle, service, StaticAuthorizations(**{side: auth}), executor, inventory, ledger, _Signer())
    return _Side(live, ledger, auth, clock, credentials, factory)


def _harness(srv: _MockProviderServer) -> MetaReferenceHarness:
    return MetaReferenceHarness(MetaReferenceConfig(srv.base_url, allow_insecure_loopback_http=True))


def _meta_factory(srv: _MockProviderServer) -> Callable[[ReservationLedger], MetaReferenceTransportFactory]:
    return lambda ledger: MetaReferenceTransportFactory(
        _harness(srv), ledger=ledger, binding=MetaReferenceBinding("99887766", ID_MAP), retrieved_at_builder=lambda _c: RETRIEVED_AT)


def _key(s: _Side) -> ReservationKey:
    return ReservationKey(s.authorization.locator().content_digest, s.authorization.single_use_nonce)


def test_reference_call_runs_only_through_reservation_revalidation_and_consumption(tmp_path: Path) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0001")
        assert srv.state.seen_requests == []
        loc = ref.side.reservations.reserve_admitted_call(admitted_collection_locator=ref.side.bundle.locator, call_side="reference")
        assert srv.state.seen_requests == [] and ref.ledger.get(loc).state == "reserved"
        outcome, finalized = execute_live_call(executor=ref.side.executor, bundle=ref.side.bundle, call_side="reference",
                                               reservation_locator=loc, inventory_port=ref.side.inventory_port)
        assert [r[0] for r in srv.state.seen_requests] == ["GET"]
        assert "/v21.0/act_99887766/insights?" in srv.state.seen_requests[0][1]
        assert outcome.result.call_side == "reference" and outcome.io_counters == ExternalIOCounters(1, 1, 1, 1)
        row = ref.ledger.get(loc)
        assert (row.state, row.phase) == ("consumed", 3) and ref.ledger.get_consumption(row.key) is not None
        assert finalized.execution_locator.artifact_type == "smart_ads/execution_receipt/v1"
        assert ref.credentials.issued[0].is_zeroized and ref.clock.calls == 3
        adapter = ref.factory.built[0]
        assert adapter.native_request_projection.endpoint == "/v21.0/act/insights"
        assert "99887766" not in repr(MetaReferenceBinding("99887766", ID_MAP))
        # Replay of the consumed reservation is refused before any credential or socket.
        with pytest.raises(ReservationUnavailableError):
            ref.side.executor.fetch_observations(make_call(ref.side.bundle, "reference", loc))
        with pytest.raises(ReservationRefusedError):
            ref.side.reservations.reserve_admitted_call(admitted_collection_locator=ref.side.bundle.locator, call_side="reference")
        assert len(srv.state.seen_requests) == 1 and len(ref.factory.built) == 1


def test_second_check_failure_prevents_meta_dispatch_and_settles_in_doubt(tmp_path: Path) -> None:
    late = make_clock(us("2026-11-11T15:10:30Z"), att_id="clock:exec-1")
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0002",
                    clocks=(make_clock(T_RES, att_id="clock:res-1"), late))
        loc = ref.side.reservations.reserve_admitted_call(admitted_collection_locator=ref.side.bundle.locator, call_side="reference")
        with pytest.raises(PreDispatchFreshnessError) as err:
            ref.side.executor.fetch_observations(make_call(ref.side.bundle, "reference", loc))
        assert err.value.reason_code == "expired_gate3_selection"
        assert srv.state.seen_requests == [] and ref.factory.built == []
        row = ref.ledger.get(loc)
        assert (row.state, row.in_doubt_reason) == ("in_doubt", "pre_dispatch_freshness_failure")
        assert ref.credentials.issued[0].is_zeroized


def test_provider_failure_after_dispatch_is_ambiguous_in_doubt_and_never_retried(tmp_path: Path) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_status = 500
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0003")
        loc = ref.side.reservations.reserve_admitted_call(admitted_collection_locator=ref.side.bundle.locator, call_side="reference")
        with pytest.raises(AmbiguousExternalEffectError) as err:
            execute_live_call(executor=ref.side.executor, bundle=ref.side.bundle, call_side="reference",
                              reservation_locator=loc, inventory_port=ref.side.inventory_port)
        assert err.value.reason_code == "transport_fetch_failed" and TOKEN not in str(err.value)
        row = ref.ledger.get(loc)
        assert (row.state, row.in_doubt_reason, row.phase) == ("in_doubt", "ambiguous_external_effect", 2)
        srv.state.meta_status = 200
        srv.state.meta_body = _graph_rows()
        with pytest.raises(ReservationUnavailableError):
            ref.side.executor.fetch_observations(make_call(ref.side.bundle, "reference", loc))
        assert len(srv.state.seen_requests) == 1


def _adapter(srv: _MockProviderServer, ledger: ReservationLedger) -> MetaReferenceTransportAdapter:
    return MetaReferenceTransportAdapter(_harness(srv), ZeroizableCredentialHandle(TOKEN.encode("ascii")), ledger=ledger,
                                         binding=MetaReferenceBinding("99887766", ID_MAP), retrieved_at_builder=lambda _c: RETRIEVED_AT)


def test_adapter_is_one_shot_reference_only_and_rejects_unreserved_calls(tmp_path: Path) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ledger = ReservationLedger(tmp_path / "empty.db")
        bundle, _ = make_bundle("live_verification_7b")
        res = ArtifactLocator.from_digest("smart_ads/authorization_reservation_record/v1", "sha256:" + "b" * 64)
        adapter = _adapter(srv, ledger)
        with pytest.raises(ClosedValidationError, match="call_side='reference'"):
            adapter.fetch(make_call(bundle, "candidate", res), deadline_seconds=5)
        with pytest.raises(ClosedValidationError, match="already closed"):
            adapter.fetch(make_call(bundle, "reference", res), deadline_seconds=5)
        bad_res = ArtifactLocator.from_digest("smart_ads/other/v1", "sha256:" + "b" * 64)
        with pytest.raises(ClosedValidationError):
            _adapter(srv, ledger).fetch(replace(make_call(bundle, "reference", res), reservation_locator=bad_res), deadline_seconds=5)
        assert srv.state.seen_requests == []
        factory = _meta_factory(srv)(ledger)
        with pytest.raises(ClosedValidationError, match="BearerCredentialPort"):
            factory.build_transport(object())  # type: ignore[arg-type]
        with pytest.raises(ClosedValidationError, match="expected ReservationLedger"):
            _adapter(srv, object())  # type: ignore[arg-type]
        with pytest.raises(ClosedValidationError, match="expected ReservationLedger"):
            _meta_factory(srv)(object())  # type: ignore[arg-type]
        with pytest.raises(ClosedValidationError):
            MetaReferenceBinding("", ID_MAP)


def test_well_formed_locator_without_a_dispatchable_row_never_reaches_the_network(tmp_path: Path) -> None:
    """H1: only a ``reserved`` row whose dispatch intent is persisted opens the transport."""
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0020")

        def refused(call: Any, match: str, ledger: Any = ref.ledger) -> None:
            with pytest.raises(ClosedValidationError, match=match):
                _adapter(srv, ledger).fetch(call, deadline_seconds=5)
            assert srv.state.seen_requests == []

        ghost = ArtifactLocator.from_digest("smart_ads/authorization_reservation_record/v1", "sha256:" + "b" * 64)
        refused(make_call(ref.side.bundle, "reference", ghost), "no reservation in the ledger")
        loc = ref.side.reservations.reserve_admitted_call(admitted_collection_locator=ref.side.bundle.locator, call_side="reference")
        call, key = make_call(ref.side.bundle, "reference", loc), _key(ref)
        assert ref.ledger.get(loc).phase == PHASE_RESERVED
        refused(call, "not claimed for dispatch")
        ref.ledger.claim(key)
        assert ref.ledger.get(loc).phase == PHASE_CLAIMED
        refused(call, "not claimed for dispatch")
        ref.ledger.mark_dispatch_started(key)
        refused(call, "no reservation in the ledger", ReservationLedger(tmp_path / "other.db"))
        refused(replace(call, admitted_collection_locator=(other := ArtifactLocator.from_digest("smart_ads/admitted_collection/v1", "sha256:" + "c" * 64)),
                        admitted_collection_digest=other.content_digest), "bound to another call")
        batch = _adapter(srv, ref.ledger).fetch(call, deadline_seconds=5)
        assert len(batch.resource_observations) == 2 and len(srv.state.seen_requests) == 1
        ref.ledger.mark_in_doubt(key, reason="ambiguous_external_effect", failure_code="test", phases=(PHASE_DISPATCH_STARTED,))
        with pytest.raises(ClosedValidationError, match="not claimed for dispatch"):
            _adapter(srv, ref.ledger).fetch(call, deadline_seconds=5)
        assert len(srv.state.seen_requests) == 1


def _dispatched(srv: _MockProviderServer, db: Path, nonce: str) -> tuple[_Side, Any]:
    """A reference side whose reservation is left ``reserved`` / dispatch-started, as a direct ``fetch`` finds it."""
    ref = _side(db, "reference", _meta_factory(srv), _BearerMaterializer(), nonce=nonce)
    loc = ref.side.reservations.reserve_admitted_call(admitted_collection_locator=ref.side.bundle.locator, call_side="reference")
    ref.ledger.claim(_key(ref))
    ref.ledger.mark_dispatch_started(_key(ref))
    return ref, make_call(ref.side.bundle, "reference", loc)


def test_one_reservation_is_dispatched_once_across_adapters_factories_and_ledger_instances(tmp_path: Path) -> None:
    """A direct ``fetch`` leaves the row dispatch-started, so the ledger phase alone cannot refuse the second one."""
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ref, call = _dispatched(srv, tmp_path / "ref.db", "nonce-ref-0060")
        _adapter(srv, ref.ledger).fetch(call, deadline_seconds=5)
        assert ref.ledger.get(call.reservation_locator).phase == PHASE_DISPATCH_STARTED
        (tmp_path / "sub").mkdir()
        reopened = ReservationLedger(tmp_path / "sub" / ".." / "ref.db")  # same database, another instance and spelling
        fresh = _meta_factory(srv)(ref.ledger).build_transport(ZeroizableCredentialHandle(TOKEN.encode("ascii")))
        for adapter in (_adapter(srv, ref.ledger), _adapter(srv, reopened), fresh):
            with pytest.raises(ClosedValidationError, match="already dispatched"):
                adapter.fetch(call, deadline_seconds=5)
        assert len(srv.state.seen_requests) == 1
        other, other_call = _dispatched(srv, tmp_path / "other.db", "nonce-ref-0061")
        _adapter(srv, other.ledger).fetch(other_call, deadline_seconds=5)
        assert len(srv.state.seen_requests) == 2


@pytest.mark.parametrize("relocate", ["move", "copy", "second_database"])
def test_dispatch_claim_survives_a_relocated_ledger(tmp_path: Path, relocate: str) -> None:
    """The claim follows the authorization and its nonce, not the path of the database that holds the reservation."""
    nonce = f"nonce-ref-relocated-{relocate}"
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ref, call = _dispatched(srv, tmp_path / "ref.db", nonce)
        _adapter(srv, ref.ledger).fetch(call, deadline_seconds=5)
        target = tmp_path / "elsewhere" / "ledger.db"
        target.parent.mkdir()
        if relocate == "second_database":
            _, again = _dispatched(srv, target, nonce)
            assert again.reservation_locator == call.reservation_locator
        else:
            (shutil.move if relocate == "move" else shutil.copy)(tmp_path / "ref.db", target)
        reopened = ReservationLedger(target)
        row = reopened.get(call.reservation_locator)
        assert (row.state, row.phase) == ("reserved", PHASE_DISPATCH_STARTED), "the ledger alone would allow a second request"
        with pytest.raises(ClosedValidationError, match="already dispatched"):
            _adapter(srv, reopened).fetch(call, deadline_seconds=5)
        assert len(srv.state.seen_requests) == 1


def test_concurrent_adapters_send_one_request_per_reservation(tmp_path: Path) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        _, call = _dispatched(srv, tmp_path / "ref.db", "nonce-ref-0062")
        barrier, outcomes = threading.Barrier(4), []

        def run() -> None:
            adapter = _adapter(srv, ReservationLedger(tmp_path / "ref.db"))
            barrier.wait()
            try:
                adapter.fetch(call, deadline_seconds=5)
                outcomes.append("sent")
            except ClosedValidationError as exc:
                outcomes.append(str(exc))

        threads = [threading.Thread(target=run) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert sorted(outcomes) == ["meta_transport: reservation was already dispatched"] * 3 + ["sent"]
        assert len(srv.state.seen_requests) == 1


def test_dispatch_claim_memory_is_bounded_and_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ref, call = _dispatched(srv, tmp_path / "ref.db", "nonce-ref-0063")
        monkeypatch.setattr("tools.readiness_ops.meta_transport_adapter.MAX_TRACKED_DISPATCH_CLAIMS", 0)
        with pytest.raises(ClosedValidationError, match="claim memory exhausted"):
            _adapter(srv, ref.ledger).fetch(call, deadline_seconds=5)
        assert srv.state.seen_requests == []


@pytest.mark.parametrize("exc_type", [RuntimeError, OSError, KeyError, ClosedValidationError])
def test_retrieval_timestamp_callback_exceptions_are_redacted(tmp_path: Path, exc_type: type[Exception]) -> None:
    """M11: the injected ``retrieved_at_builder`` may raise anything."""
    def leak(_call: Any) -> str:
        raise exc_type("vault://secret-path token=hunter2")

    with _MockProviderServer() as srv:
        ref, call = _dispatched(srv, tmp_path / "ref.db", "nonce-ref-0064")
        adapter = MetaReferenceTransportAdapter(_harness(srv), ZeroizableCredentialHandle(TOKEN.encode("ascii")), ledger=ref.ledger,
                                                binding=MetaReferenceBinding("99887766", ID_MAP), retrieved_at_builder=leak)
        with pytest.raises(ClosedValidationError) as err:
            adapter.fetch(call, deadline_seconds=5)
        assert str(err.value) == "meta_transport: retrieved_at_builder failed"
        assert err.value.__cause__ is None and err.value.__suppress_context__
        assert srv.state.seen_requests == []


@pytest.mark.parametrize(("row_side", "target"), [("candidate", CANDIDATE_PROVIDER_TARGET_REF), ("reference", CANDIDATE_PROVIDER_TARGET_REF)])
def test_dispatched_row_of_another_side_or_target_is_refused(tmp_path: Path, row_side: str, target: str) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        bundle, _ = make_bundle("live_verification_7b")
        auth = _authorization(bundle, row_side, "nonce-other-01", target=target)
        row = _side(tmp_path / "row.db", row_side, _meta_factory(srv), _BearerMaterializer(), nonce="nonce-other-01", reserved_auth=auth)
        loc = row.side.reservations.reserve_admitted_call(admitted_collection_locator=bundle.locator, call_side=row_side)
        key = row.ledger.get(loc).key
        row.ledger.claim(key)
        row.ledger.mark_dispatch_started(key)
        with pytest.raises(ClosedValidationError, match="bound to another call"):
            _adapter(srv, row.ledger).fetch(make_call(bundle, "reference", loc), deadline_seconds=5)
        assert srv.state.seen_requests == []


def test_ledger_failure_and_exhausted_deadline_stop_the_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0021")
        loc = ref.side.reservations.reserve_admitted_call(admitted_collection_locator=ref.side.bundle.locator, call_side="reference")
        ref.ledger.claim(_key(ref))
        ref.ledger.mark_dispatch_started(_key(ref))
        call, real_get = make_call(ref.side.bundle, "reference", loc), ref.ledger.get

        def broken(_loc: Any) -> Any:
            raise RuntimeError("postgresql://admin:hunter2@db/ledger")

        monkeypatch.setattr(ref.ledger, "get", broken)
        with pytest.raises(ClosedValidationError) as err:
            _adapter(srv, ref.ledger).fetch(call, deadline_seconds=5)
        assert str(err.value) == "meta_transport: reservation ledger unavailable"

        def slow(locator: Any) -> Any:
            time.sleep(1.1)
            return real_get(locator)

        # The time spent on the ledger read is charged to the dispatch deadline.
        monkeypatch.setattr(ref.ledger, "get", slow)
        with pytest.raises(ClosedValidationError, match="dispatch deadline exhausted"):
            _adapter(srv, ref.ledger).fetch(call, deadline_seconds=1)
        assert srv.state.seen_requests == []


def _pipeboard_like_candidate() -> FakeTransportFactory:
    return FakeTransportFactory(batch=app._make_default_live_batch())


def _candidate(_ledger: ReservationLedger) -> FakeTransportFactory:
    return _pipeboard_like_candidate()


def _reconcile(dual: Dual7BOutcome, srv: _MockProviderServer, cand: _Side, ref: _Side, **overrides: Any) -> Any:
    admitted = cand.side.bundle.admitted
    kwargs: dict[str, Any] = dict(
        candidate_ledger=cand.ledger, reference_ledger=ref.ledger, harness=_harness(srv),
        tolerance_profiles={m: profile_dict(m) for m in (IMPRESSIONS, CLICKS, SPEND)},
        gate3_selection_locator=admitted.purpose_prerequisite_locators.gate3_selection_receipt_locator,
        canonical_query_contract=admitted.canonical_query_contract,
        authorized_certification_scope="scope:campaigns-active", migration_run_context_locator=RUN_LOC)
    return reconcile_7b_outcomes(dual, **{**kwargs, **overrides})


def test_dual_7b_runs_both_sides_isolated_and_reconciles(tmp_path: Path) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        cand = _side(tmp_path / "cand.db", "candidate", _candidate, FakeCredentials(), nonce="nonce-cand-0001")
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0011")
        dual = run_dual_7b_calls(candidate=cand.side, reference=ref.side)
        assert dual.effect_authorized is False
        assert (dual.candidate.call_side, dual.reference.call_side) == ("candidate", "reference")
        assert cand.ledger.get(dual.candidate.reservation_locator).state == "consumed"
        assert ref.ledger.get(dual.reference.reservation_locator).state == "consumed"
        assert cand.factory.fetches == 1 and len(srv.state.seen_requests) == 1
        for done in (dual.candidate, dual.reference):
            assert done.outcome.result.integrity is not None and done.outcome.result.integrity.is_signed
        assert _reconcile(dual, srv, cand, ref).bundle_outcome == "verified"


def test_dual_7b_refuses_shared_nonce_executor_or_swapped_sides_before_any_reservation(tmp_path: Path) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        cand = _side(tmp_path / "cand.db", "candidate", _candidate, FakeCredentials(), nonce="nonce-shared-01")
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-shared-01")
        with pytest.raises(Dual7BIsolationError, match="distinct authorizations and nonces"):
            run_dual_7b_calls(candidate=cand.side, reference=ref.side)
        ref2 = _side(tmp_path / "ref2.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0009")
        with pytest.raises(Dual7BIsolationError, match="distinct executors"):
            run_dual_7b_calls(candidate=cand.side, reference=replace(ref2.side, executor=cand.side.executor))
        with pytest.raises(Dual7BIsolationError, match="call_side='candidate'"):
            run_dual_7b_calls(candidate=ref2.side, reference=cand.side)
        same_target = _side(tmp_path / "ref3.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0010")
        bad_auth = _authorization(same_target.side.bundle, "reference", "nonce-ref-0010", target=CANDIDATE_PROVIDER_TARGET_REF)
        with pytest.raises(Dual7BIsolationError, match="provider targets"):
            run_dual_7b_calls(candidate=cand.side, reference=replace(same_target.side, authorizations=StaticAuthorizations(reference=bad_auth)))
        assert cand.ledger.get_by_key(_key(cand)) is None and ref2.ledger.get_by_key(_key(ref2)) is None
        assert cand.factory.fetches == 0 and srv.state.seen_requests == []


def test_dual_7b_reference_never_runs_when_candidate_fails(tmp_path: Path) -> None:
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        cand = _side(tmp_path / "cand.db", "candidate", lambda _l: FakeTransportFactory(batch=app._make_default_live_batch(), mode="raise_on_fetch"),
                     FakeCredentials(), nonce="nonce-cand-0002")
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0002")
        with pytest.raises(AmbiguousExternalEffectError):
            run_dual_7b_calls(candidate=cand.side, reference=ref.side)
        assert cand.ledger.get_by_key(_key(cand)).state == "in_doubt"
        assert ref.ledger.get_by_key(_key(ref)) is None and srv.state.seen_requests == []


def test_dual_7b_refuses_unsigned_or_foreign_wiring_before_any_reservation(tmp_path: Path) -> None:
    """H3: a side that could only produce unsigned receipts is refused while nothing is consumed yet."""
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        cand = _side(tmp_path / "cand.db", "candidate", _candidate, FakeCredentials(), nonce="nonce-cand-0030")
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0030")
        no_service = _side(tmp_path / "r2.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0031", service_signer=None)
        no_executor = _side(tmp_path / "r3.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0032", executor_signer=None)
        unsigned = make_authorization(ref.side.bundle, "reference", nonce="nonce-ref-0030")
        unsigned = replace(unsigned, subject=replace(unsigned.subject, provider_target_ref=REFERENCE_PROVIDER_TARGET_REF))
        cases = (
            (replace(ref.side, signer_port=None), "requires a ReservationLedger and an EnvelopeSignerPort"),
            (replace(ref.side, ledger=cand.ledger), "must use the side's ledger"),
            (no_service.side, "must sign their receipts"), (no_executor.side, "must sign their receipts"),
            (replace(ref.side, authorizations=StaticAuthorizations(reference=unsigned)), "authorization must be P1-signed"),
        )
        for bad, match in cases:
            with pytest.raises(Dual7BIsolationError, match=match):
                run_dual_7b_calls(candidate=cand.side, reference=bad)  # type: ignore[arg-type]
        for side in (cand, ref, no_service, no_executor):
            assert side.ledger.get_by_key(_key(side)) is None
        assert cand.factory.fetches == 0 and srv.state.seen_requests == []


@pytest.mark.parametrize("drifting", ["candidate", "reference"])
def test_receipt_reserved_after_the_precheck_is_compared_and_settled_in_doubt(tmp_path: Path, drifting: str) -> None:
    """H2: the reservation service resolves another receipt than the one the isolation check approved."""
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        bundle, _ = make_bundle("live_verification_7b")
        # The receipt really reserved reuses the other side's nonce; the claimed labels look isolated.
        other = _authorization(bundle, drifting, "nonce-cand-0040" if drifting == "reference" else "nonce-ref-0040")
        cand = _side(tmp_path / "cand.db", "candidate", _candidate, FakeCredentials(), nonce="nonce-cand-0040",
                     reserved_auth=other if drifting == "candidate" else None)
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0040",
                    reserved_auth=other if drifting == "reference" else None)
        with pytest.raises(Dual7BIsolationError, match=f"{drifting} reserved receipt differs from the isolated authorization"):
            run_dual_7b_calls(candidate=cand.side, reference=ref.side)
        bad = cand if drifting == "candidate" else ref
        row = bad.ledger.get_by_key(ReservationKey(other.locator().content_digest, other.single_use_nonce))
        assert (row.state, row.failure_code, row.phase) == ("in_doubt", "dual_7b_isolation_failure", PHASE_RESERVED)
        assert srv.state.seen_requests == [] and cand.factory.fetches == (0 if drifting == "candidate" else 1)


def test_reconcile_reads_the_ledgers_and_refuses_forged_outcomes(tmp_path: Path) -> None:
    """H2: relabelled sides, foreign ledgers and edited receipts never reach the fact comparison."""
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_rows()
        cand = _side(tmp_path / "cand.db", "candidate", _candidate, FakeCredentials(), nonce="nonce-cand-0050")
        ref = _side(tmp_path / "ref.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0050")
        dual = run_dual_7b_calls(candidate=cand.side, reference=ref.side)
        relabelled = replace(dual.candidate, call_side="reference")
        edited = replace(dual.reference, outcome=replace(dual.reference.outcome, result=dual.candidate.outcome.result))
        borrowed = replace(dual.reference, authorization=dual.candidate.authorization)
        swapped_receipt = replace(dual.reference, finalized=dual.candidate.finalized)
        other_run = ArtifactLocator.from_digest(RUN_LOC.artifact_type, "sha256:" + "9" * 64)
        other_query = replace(cand.side.bundle.admitted.canonical_query_contract, requested_capabilities=("cap:other-v1",))
        cases: tuple[tuple[Any, dict[str, Any], str], ...] = (
            (replace(dual, reference=relabelled), dict(reference_ledger=cand.ledger), "not bound to its side"),
            (replace(dual, reference=relabelled), {}, "reservation is not in its ledger"),
            (dual, dict(candidate_ledger=ref.ledger, reference_ledger=cand.ledger), "reservation is not in its ledger"),
            (replace(dual, reference=edited), {}, "outcome differs from the receipts"),
            (replace(dual, reference=borrowed), {}, "outcome differs from the receipts"),
            (replace(dual, reference=swapped_receipt), {}, "outcome differs from the receipts"),
            (Dual7BOutcome(dual.reference, dual.candidate), {}, "outcome sides are swapped"),
            (dual, dict(migration_run_context_locator=other_run), "another migration run"),
            (dual, dict(canonical_query_contract=other_query), "another canonical query"),
        )
        for forged, overrides, match in cases:
            with pytest.raises(Dual7BIsolationError, match=match):
                _reconcile(forged, srv, cand, ref, **overrides)
        reserved_only = _side(tmp_path / "r2.db", "reference", _meta_factory(srv), _BearerMaterializer(), nonce="nonce-ref-0051")
        loc = reserved_only.side.reservations.reserve_admitted_call(admitted_collection_locator=reserved_only.side.bundle.locator, call_side="reference")
        pending = replace(dual.reference, authorization=reserved_only.authorization, reservation_locator=loc)
        with pytest.raises(Dual7BIsolationError, match="was not consumed"):
            _reconcile(replace(dual, reference=pending), srv, cand, reserved_only)
        assert _reconcile(dual, srv, cand, ref).bundle_outcome == "verified"
