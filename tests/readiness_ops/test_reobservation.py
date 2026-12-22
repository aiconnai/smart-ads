"""Later observation of an unchanged custody head, with a registry-signed clock."""
from dataclasses import replace

import pytest

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedClockState
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops.test_authenticated_clock import _signed_clock_envelope
from tests.readiness_ops.test_ceremony_identity import _current, _seal
from tests.readiness_ops.test_operational_composition import dependencies, identity
from tests.readiness_ops.test_operational_host import packet, role_keys, setup
from tools.readiness_ops import ceremony, operational_composition as composition
from tools.readiness_ops.ceremony_identity import inspect_checkpoint
from tools.readiness_ops.custody import SimulatedCustody
from tools.readiness_ops.operational_host import checkpoint_digest
from tools.readiness_ops.reobservation import reobserve


def _at(second):
    return f"2026-11-11T04:12:{second:02d}.000000Z"


def with_clock(packet, instant, role="clock", slot="slot:one"):
    """Dependencies whose clock carries a real Ed25519 signature under the pinned registry."""
    signer, evidence, _ = packet
    body = {"$schema": ClockAttestation.SCHEMA, "attestation_id": "clock:test-01", "now_utc": instant,
            "uncertainty_ms": 0, "issued_at_utc": "2026-11-11T04:11:00Z",
            "valid_until_utc": "2026-11-11T04:15:00Z", "maximum_age_seconds": 600}
    return _compose(evidence, world.sign_as(signer, body, role), slot)


def _compose(evidence, envelope, slot="slot:one"):
    base = dependencies(evidence)
    clock = ResolvedClockState(ceremony._loc(envelope),
                               ClockAttestation.from_dict(envelope, require_signed=True), 1000)
    args = (base.candidate, base.reference, clock, slot, "slot:two")
    return composition.Composition(*args, composition.composition_digest(*args, **identity(evidence)))


@pytest.fixture
def cycle(setup, packet):
    config, _, _, evidence = setup
    pins = packet[2]
    initial = inspect_checkpoint(config, evidence, pins, dependencies(evidence))
    assert initial["status"] == "PASS"

    def look(head=initial, second=1, **changes):
        contract = _current(config)
        args = dict(contract=contract, evidence=evidence, pins=pins, head=head["checkpoint"],
                    trusted_head_digest=head["checkpoint_digest"],
                    trusted_checkpoint_digest=contract.checkpoint_digest)
        args["dependencies"] = changes.pop("dependencies", None) or with_clock(packet, _at(second))
        return reobserve(**(args | changes))

    def advance(prior, deps=None):
        contract = _current(config)
        result = inspect_checkpoint(contract, evidence, pins, deps or dependencies(evidence),
                                    previous=prior["checkpoint"],
                                    trusted_previous_digest=prior["checkpoint_digest"],
                                    trusted_checkpoint_digest=contract.checkpoint_digest)
        assert result["status"] == "PASS"
        return result

    def seal():
        return _seal(config, evidence, pins, dependencies(evidence))

    return config, initial, look, advance, seal


def test_every_phase_keeps_head_and_journal(cycle):
    config, initial, look, advance, seal = cycle

    def check(head, stage, sequence):
        before = checkpoint_digest(config.journal, config.run_digest)
        result = look(head)
        assert result["status"] == "PASS" and result["effect_authorized"] is result["dispatch_available"] is False
        assert result["checkpoint_digest"] == head["checkpoint_digest"]
        assert (result["observation"]["stage"], result["observation"]["sequence"]) == (stage, sequence)
        assert checkpoint_digest(config.journal, config.run_digest) == before

    check(initial, "new", 1)
    runner = seal()
    assert look(initial)["status"] == "BLOCKED"
    sealed = advance(initial)
    check(sealed, "sealed", 2)
    runner._write("publish", record="1" * 64)
    assert look(sealed)["status"] == "BLOCKED"
    pending = advance(sealed)
    check(pending, "publication_in_doubt", 3)
    runner._write("complete", record="1" * 64, head="2" * 64)
    assert look(pending)["status"] == "BLOCKED"
    check(advance(pending), "recorded", 4)


@pytest.mark.parametrize("change", ["regressed", "same_instant", "unverified_signature", "wrong_role", "pins",
                                    "scope", "evidence", "head", "checkpoint", "journal"])
def test_rejected_observation(cycle, packet, change):
    config, initial, look, _, _ = cycle
    assert look()["status"] == "PASS"
    evidence, pins = packet[1], packet[2]
    changes = {}
    if change in ("regressed", "same_instant"):
        changes["second"] = 0
        if change == "regressed":
            changes["dependencies"] = with_clock(packet, "2026-11-11T04:11:59.000000Z")
    elif change == "unverified_signature":
        envelope = _signed_clock_envelope(
            InMemoryCellObjectStore(), ceremony._loc(evidence["registry"]), now_utc=_at(1), uncertainty_ms=0,
            issued_at_utc="2026-11-11T04:11:00Z", valid_until_utc="2026-11-11T04:15:00Z")
        changes["dependencies"] = _compose(evidence, envelope)
    elif change == "wrong_role":
        changes["dependencies"] = with_clock(packet, _at(1), role="gate3_selector")
    elif change == "pins":
        changes["pins"] = dict(pins, extra_ref="changed")
    elif change == "scope":
        changes["dependencies"] = with_clock(packet, _at(1), slot="slot:changed")
    elif change == "evidence":
        changes["evidence"] = dict(evidence, cert7a={})
    elif change == "head":
        changes["trusted_head_digest"] = "sha256:" + "0" * 64
    elif change == "checkpoint":
        changes["trusted_checkpoint_digest"] = "sha256:" + "0" * 64
    else:
        (config.journal / "foreign").touch(mode=0o600)
    result = look(**changes)
    assert result["status"] == "BLOCKED" and "observation" not in result


def test_observed_floor_binds_custody_without_moving_head(cycle, packet):
    _, initial, look, advance, seal = cycle
    service = SimulatedCustody()
    first = initial["checkpoint_digest"]
    lease = service.enroll(initial, first)
    seen = look(second=5)
    service.observe(lease, seen, seen["observation_digest"])
    with pytest.raises(ValueError):
        service.observe(lease, seen, seen["observation_digest"])
    prior = dict(previous=seen["observation"], trusted_previous_digest=seen["observation_digest"])
    assert look(second=3, **prior)["status"] == "BLOCKED"
    later = look(second=6, **prior)
    assert later["observation"]["previous_observation"] == seen["observation_digest"]
    assert look(second=6, previous=seen["observation"])["status"] == "BLOCKED"
    service.write(lease, first, "same-head")
    seal()
    stale = advance(initial)
    with pytest.raises(ValueError):
        service.advance(lease, stale, stale["checkpoint_digest"])
    fresh = advance(initial, with_clock(packet, _at(7)))
    service.advance(lease, fresh, fresh["checkpoint_digest"])
    with pytest.raises(ValueError):
        service.observe(lease, later, later["observation_digest"])


def test_changed_journal_bytes_with_same_phase(cycle):
    _, initial, look, advance, seal = cycle
    runner = seal()
    sealed = advance(initial)
    assert look(sealed)["status"] == "PASS"
    for stage in ("sealed", "collected"):
        runner._file(stage).unlink()
        runner._write(stage, record="2" * 64)
    assert look(sealed)["status"] == "BLOCKED"


def test_unknown_contract_is_not_an_observation(cycle):
    config, _, look, _, _ = cycle
    assert look(contract=replace(config, run_digest="sha256:" + "1" * 64))["status"] == "BLOCKED"
