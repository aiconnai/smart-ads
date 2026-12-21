"""Gate 3 with signed synthetic samples, real reservations and only numeric loopback."""
from itertools import count
from unittest.mock import patch

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts import canonicalize_jcs
from smart_ads.ports.cell_runtime import ClockAttestation
from tests._signed_read import DeterministicDomainP1Verifier, _KEY_ID, _TEST_MAC_SECRET, _put_signed_env
from tests.readiness_ops import test_execution_host as fixture
from tools.readiness_ops.authenticated_clock import SignedHttpClockAdapter, SignedHttpClockConfig, challenge_attestation_id
from tools.readiness_ops.execution_host import FixtureCandidate, FixtureCredentials

example, databases, role_keys = fixture.example, fixture.databases, fixture.role_keys


def _clock(monkeypatch, samples, events):
    store = InMemoryCellObjectStore()
    schema = "smart_ads/key_authorization_registry/v1"
    registry = store.put_json_artifact(schema, {"$schema": schema, "keys": [_KEY_ID]})
    sequence = count()
    adapter = SignedHttpClockAdapter(
        SignedHttpClockConfig("https://clock.invalid", max_uncertainty_ms=1000,
                              pinned_key_registry_locator=registry, require_strict_monotonicity=True),
        store=store, signature_verifier=DeterministicDomainP1Verifier(secret=_TEST_MAC_SECRET),
        challenge_supplier=lambda: f"synthetic-challenge-{next(sequence):06d}",
    )

    def signed_bytes(nonce):
        instant, uncertainty = next(samples)
        events.append("clock")
        body = dict(attestation_id=challenge_attestation_id(nonce), now_utc=instant.replace("Z", ".000000Z"),
                    issued_at_utc="2026-11-11T04:03:00Z", valid_until_utc="2026-11-11T04:33:00Z",
                    uncertainty_ms=uncertainty, maximum_age_seconds=1800)
        return canonicalize_jcs(_put_signed_env(store, ClockAttestation.SCHEMA, body, registry)[0])

    monkeypatch.setattr(adapter, "_fetch_attestation_bytes", signed_bytes)
    return adapter


@pytest.mark.parametrize("index,instant,uncertainty", [
    (None, "", 0),
    (0, "04:04:59", 0),  # selection not started
    (0, "04:19:01", 0),  # less than the 60-second dispatch budget
    (0, "04:10:00", 1001),
    (1, "04:09:59", 0),  # authenticated time regressed
    (1, "04:19:00", 1),  # uncertainty carries deadline past selection
    (1, "04:20:01", 0),
    (3, "04:20:01", 0),  # candidate consumed, no reference reservation
    (4, "04:20:01", 0),  # reference handle already materialized
])
def test_window_on_both_sides(example, monkeypatch, index, instant, uncertainty):
    host, server = example
    events = []
    samples = [(t, 0) for side in ("candidate", "reference") for t in fixture.dual.CLOCKS[side]]
    if index is not None:
        samples[index] = (f"2026-11-11T{instant}Z", uncertainty)
    clock = _clock(monkeypatch, iter(samples), events)
    for side in (host.pair.candidate, host.pair.reference):
        monkeypatch.setattr(side.reservations, "_clock", clock)
        monkeypatch.setattr(side.executor, "_clock", clock)

    def observe(name, fn):
        def call(*args, **kwargs):
            events.append(name)
            return fn(*args, **kwargs)
        return call

    ledger = type(host.pair.candidate.ledger)
    with patch.object(ledger, "reserve", observe("reserve", ledger.reserve)), \
            patch.object(FixtureCredentials, "materialize", observe("handle", FixtureCredentials.materialize)), \
            patch.object(FixtureCandidate, "fetch", observe("fetch", FixtureCandidate.fetch)):
        runner = host.runner()
        result = runner.run()
        one = ["clock", "reserve", "handle", "clock", "fetch", "clock"]
        if index is None:
            assert events == one + ["clock", "reserve", "handle", "clock", "clock"]
            assert result.status == "complete"
        else:
            expected = one if index >= 3 else []
            expected += ["clock"] if index in (0, 3) else ["clock", "reserve", "handle", "clock"]
            assert events == expected
            assert result.status == "collection_in_doubt"
        before = events.copy()
        assert runner.run().status == runner.resume().status == result.status
        assert events == before
        assert len(server.seen_requests) == int(index is None)
        assert result.effect_authorized is False
