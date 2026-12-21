"""One coherent signed release, isolated transports and durable readback."""
from contextlib import ExitStack
from dataclasses import replace
from unittest.mock import Mock
import json

import pytest

from tests.provider_runtime._support import _pg_connect, open_ledger, postgres_provider_schema
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops import test_dual_7b_end_to_end as dual
from tests.readiness_ops import test_live_certification_service as heads
from tests.readiness_ops._execution_packet import build_packet
from tests.readiness_ops.test_ceremony import AT
from tools.provider_runtime.ports import AuthorityHead
from tools.readiness_ops import ceremony
from tools.readiness_ops.certification_runner import OfflinePair, Publication
from tools.readiness_ops.execution_host import FixtureCandidate, FixtureCredentials, OfflineHost, main

role_keys = world.role_keys


@pytest.fixture
def databases(tmp_path, request):
    with ExitStack() as stack:
        mode = getattr(request, "param", "sqlite")
        if mode in ("postgresql", "shared_schema"):
            first = stack.enter_context(postgres_provider_schema())
            second = first if mode == "shared_schema" else stack.enter_context(postgres_provider_schema())
            candidate, reference = open_ledger(first), open_ledger(second)
            spec = stack.enter_context(postgres_provider_schema(apply_migrations=False))
            backend = heads.Backend("postgresql", lambda: _pg_connect(spec), heads.POSTGRESQL_HEAD_DIALECT)
        else:
            candidate, reference = (open_ledger(tmp_path / f"{side}.db") for side in ("candidate", "reference"))
            backend = heads.Backend("sqlite", heads._sqlite_connect(tmp_path / "head.db"), heads.SQLITE_HEAD_DIALECT)
        yield candidate, reference, backend


@pytest.fixture
def example(tmp_path, role_keys, monkeypatch, databases):
    from tools.readiness_ops import meta_transport_adapter as transport

    monkeypatch.setattr(transport, "_DISPATCH_CLAIMS", transport._DispatchClaims())
    ev, evidence, pins = build_packet(tmp_path, role_keys)
    with dual._MockProviderServer() as server:
        server.state.meta_body = dual._graph_body()
        server.state.required_token = "synthetic-loopback-only"
        yield make_host(tmp_path, databases, (ev, evidence, pins), server.base_url), server.state


def make_host(tmp_path, databases, packet, url, *, reopen=False, binding=None):
    ev, evidence, pins = packet
    report = ceremony.assess(evidence, pins, at=AT, uncertainty_ms=0)
    assert report["status"] == "PASS"
    candidate_ledger, ledger, backend = databases
    if reopen:
        db = heads.LiveCertHeadStore(backend.connect, backend.dialect)
        db.verify_schema()
        service = heads._service(ev, db)
    else:
        service = heads._make_world(backend, ev).service
    pub = Publication(service, ev.store, ev.verifier, world.policy_for(ev), heads.FIN1, heads.ISS1, heads.UNTIL, heads.PUB1)
    harness = dual.MetaReferenceHarness(dual.MetaReferenceConfig(url, allow_insecure_loopback_http=True))
    factory = dual.MetaReferenceTransportFactory(
        harness, ledger=ledger, retrieved_at_builder=lambda _: dual.b7b.REFERENCE_AT,
        binding=binding or dual.MetaReferenceBinding("99887766", {"9001": dual.b7b.REF_A, "9002": dual.b7b.REF_B}),
    )
    candidate = dual._side(ev, tmp_path, "candidate", FixtureCandidate(dual._candidate_factory().batch),
                           FixtureCredentials(), candidate_ledger)
    reference = dual._side(ev, tmp_path, "reference", factory, FixtureCredentials(), ledger)
    authority = AuthorityHead(evidence["head"]["epoch"], ceremony._loc(evidence["head"]).content_digest)
    for side in (candidate, reference):
        side.executor._authority = side.reservations._authority = dual.ScriptedAuthority(authority)

    def seal(current, result):
        return dual._sealed_subject(ev, current, result, factory.built[0].native_request_projection.to_dict())

    pair = OfflinePair(candidate, reference, harness, dual._profiles(ev), ev.subject.gate3_selection_locator,
                       ev.fingerprint["authorized_certification_scope"], ev.run_loc, seal, ev.store)
    host = OfflineHost(tmp_path, pair, pub, lambda: (evidence, pins), lambda: (AT, 0),
                       report["evidence_digest"], report["pins_digest"], synthetic=True)
    return host


@pytest.mark.parametrize("databases", ["sqlite", "postgresql"], indirect=True)
def test_complete(example, capsys):
    host, state = example
    assert host.runner().simulate().status == "ready"
    assert main(["run"], host=host) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "complete" and result["effect_authorized"] is False
    assert len(state.seen_requests) == 1
    for command in ("resume", "verify", "run"):
        assert main([command], host=host) == 0
        assert json.loads(capsys.readouterr().out) == result
    assert len(state.seen_requests) == 1


def test_standalone_cannot_run_without_trusted_host(capsys):
    assert main(["run"]) == 1
    assert json.loads(capsys.readouterr().out) == {"status": "blocked", "effect_authorized": False, "head_digest": None}


def test_invalid_bindings_stop_before_dispatch(example, monkeypatch):
    host, state = example
    pair = host.pair
    assert host.preflight()
    for changed in (
        replace(host, synthetic=False),
        replace(host, pins_digest="sha256:" + "1" * 64),
        replace(host, evidence_digest="sha256:" + "1" * 64),
        replace(host, instant=lambda: ("2026-11-11T05:01:00Z", 0)),
        replace(host, instant=lambda: (AT, 1001)),
        replace(host, pair=replace(pair, run=pair.selection)),
        replace(host, pair=replace(pair, selection=pair.run)),
        replace(host, pair=replace(pair, scope="other")),
        replace(host, pair=replace(pair, reference=replace(pair.reference, ledger=pair.candidate.ledger))),
        replace(host, pair=replace(pair, reference=replace(pair.reference, authorizations=pair.candidate.authorizations))),
    ):
        assert changed.runner().run().status == "blocked"
    for obj, field, value in (
        (pair.harness, "_host", "example.invalid"),
        (pair.candidate.executor, "_factory", Mock()),
        (pair.reference.executor, "_credentials", Mock()),
        (pair.candidate.executor, "_authority", dual.ScriptedAuthority(dual.HEAD0)),
        (pair.reference.reservations, "_selection", dual.ScriptedSelection(None)),
        (pair.candidate.executor, "_ledger", pair.reference.ledger),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(obj, field, value)
            assert host.runner().run().status == "blocked"
    assert not state.seen_requests
    assert host.runner().status().status == "new"


def test_recheck_after_dispatched_pair_blocks_publication_and_restart_drift(example):
    host, state = example
    evidence, pins = host.inventory()

    def instant():
        return ("2026-11-11T05:01:00Z" if state.seen_requests else AT), 0

    assert replace(host, instant=instant).runner().run().status == "blocked"
    assert len(state.seen_requests) == 1
    assert not list(host.journal.glob("*.publish.json"))
    changed = dict(evidence, ignored_extension="replaced after loss")
    repinned = ceremony.assess(changed, pins, at=AT, uncertainty_ms=0)
    assert repinned["status"] == "PASS"
    replacement = replace(host, inventory=lambda: (changed, pins), evidence_digest=repinned["evidence_digest"])
    assert replacement.runner().resume().status == "blocked"
    assert not list(host.journal.glob("*.publish.json"))
    assert len(state.seen_requests) == 1


def test_bad_credential_evidence_at_final_preflight_blocks_publication(example):
    host, state = example
    evidence, pins = host.inventory()

    def inventory():
        current = dict(evidence, reference=evidence["candidate"]) if state.seen_requests else evidence
        return current, pins

    changed = replace(host, inventory=inventory)
    assert changed.runner().run().status == "blocked"
    assert changed.runner().resume().status == "blocked"
    assert not list(host.journal.glob("*.publish.json"))
    assert len(state.seen_requests) == 1


@pytest.mark.parametrize("databases", ["shared_schema"], indirect=True)
def test_two_postgres_handles_on_one_schema_are_not_independent(example):
    host, state = example
    assert host.pair.candidate.ledger is not host.pair.reference.ledger
    assert host.runner().run().status == "blocked"
    assert host.runner().status().status == "new"
    assert not state.seen_requests


def test_expired_dispatch_window_allows_only_confirming_a_lost_ack(example, monkeypatch):
    host, state = example
    original = Publication.publish
    calls = []

    def lose_ack(self, subject):
        calls.append(original(self, subject))
        raise TimeoutError

    monkeypatch.setattr(Publication, "publish", lose_ack)
    assert host.runner().run().status == "publication_in_doubt"
    late = replace(host, instant=lambda: ("2026-11-11T05:01:00Z", 0))
    assert not late.preflight()
    assert late.runner().resume().status == "complete"
    assert late.runner().verify().status == "complete"
    evidence, pins = late.inventory()
    altered = replace(late, inventory=lambda: (dict(evidence, changed=True), pins))
    assert altered.runner().verify().status == "blocked"
    assert len(calls) == len(state.seen_requests) == 1


def test_recovery_failure_before_publish_does_not_claim_intent(example, monkeypatch):
    host, state = example
    with monkeypatch.context() as patch:
        patch.setattr(OfflineHost, "_recover", lambda self: None)
        assert host.runner().run().status == "blocked"
    assert host.runner().status().status == "sealed"
    assert not list(host.journal.glob("*.publish.json"))
    assert host.runner().resume().status == "complete"
    assert len(state.seen_requests) == 1


def test_head_readback_uses_pinned_verifier(example):
    host, state = example
    # An injected publication reader must not replace the inventory trust root.
    verifier = Mock(side_effect=AssertionError("unexpected injected verifier"))
    alt = replace(host, publication=replace(host.publication, verifier=verifier))
    assert alt.runner().run().status == "complete"
    assert alt.runner().verify().status == "complete"
    assert not verifier.mock_calls
    assert len(state.seen_requests) == 1


def test_inventory_must_follow_collection_intent(example):
    host, state = example
    host._checkpoint(claim=True)
    assert host.runner().status().status == "blocked"
    assert host.runner().run().status == "blocked"
    assert not list(host.journal.glob("*.collect.json"))
    assert not state.seen_requests
