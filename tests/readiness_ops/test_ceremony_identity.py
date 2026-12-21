from dataclasses import replace

import pytest

from tests.readiness_ops.test_operational_composition import dependencies, identity
from tests.readiness_ops.test_operational_host import packet, role_keys, setup
from tools.readiness_ops import ceremony, operational_composition as composition
from tools.readiness_ops.ceremony_identity import inspect_checkpoint, split_pins
from tools.readiness_ops.certification_runner import CertificationRunner
from tools.readiness_ops.operational_host import checkpoint_digest


def _seal(config, evidence, pins, deps):
    runner = CertificationRunner(config.journal, config.run_digest)
    inv = ceremony.assess(evidence, pins, at=deps.clock.attestation.now_utc, uncertainty_ms=0)
    runner._write("inventory", **{k: inv[k + "_digest"].removeprefix("sha256:") for k in ("evidence", "pins")})
    runner._write("collect")
    runner._write("collected", record="1"*64)
    runner._write("sealed", record="1"*64)
    return runner


def _current(config):
    return replace(config, checkpoint_digest=checkpoint_digest(config.journal, config.run_digest))


def test_flat_legacy_pins_do_not_survive_reenrollment(setup, packet):
    config, _, _, evidence = setup
    deps = dependencies(evidence)
    pins = dict(packet[2], host={"checkpoint_digest": config.checkpoint_digest}, composition_digest=deps.expected_digest)
    assert split_pins(pins) == packet[2]
    _seal(config, evidence, pins, deps)
    current = _current(config)
    assert composition.assess(current, evidence, pins, deps, replacement=True)["status"] == "PASS"
    changed = dict(pins, host={"checkpoint_digest": current.checkpoint_digest})
    assert composition.assess(current, evidence, changed, deps, replacement=True)["status"] == "BLOCKED"
    assert composition.assess(current, evidence, split_pins(pins), deps, replacement=True)["status"] == "BLOCKED"


@pytest.fixture
def cycle(setup, packet):
    config, _, _, evidence = setup
    deps = dependencies(evidence)
    pins = packet[2]
    initial = inspect_checkpoint(config, evidence, pins, deps)
    assert initial["status"] == "PASS"
    runner = _seal(config, evidence, pins, deps)

    def inspect(prior=initial, **changes):
        contract = _current(config)
        args = dict(contract=contract, evidence=evidence, pins=pins, dependencies=deps,
                    previous=prior["checkpoint"], trusted_previous_digest=prior["checkpoint_digest"],
                    trusted_checkpoint_digest=contract.checkpoint_digest)
        return inspect_checkpoint(**(args | changes))

    return runner, initial, inspect


def test_successors_and_replay(cycle):
    runner, initial, inspect = cycle
    sealed = inspect()
    assert sealed["status"] == "PASS" and not sealed["effect_authorized"]
    assert sealed["ceremony_digest"] == initial["ceremony_digest"]
    assert inspect(sealed)["status"] == "BLOCKED"
    assert inspect(previous=dict(initial["checkpoint"], sequence=9))["status"] == "BLOCKED"
    assert inspect(trusted_checkpoint_digest=initial["checkpoint"]["snapshot"])["status"] == "BLOCKED"
    runner._write("publish", record="1"*64)
    pending = inspect(sealed)
    assert pending["checkpoint"]["sequence"] == 3
    assert pending["checkpoint"]["predecessor"] == sealed["checkpoint_digest"]
    assert inspect(initial, trusted_previous_digest=pending["checkpoint_digest"])["status"] == "BLOCKED"
    runner._file("publish").unlink()
    assert inspect(pending)["status"] == "BLOCKED"


def test_rewritten_history_blocked_even_when_volume_reanchored(cycle):
    runner, _, inspect = cycle
    prior = inspect()
    for stage in ("sealed", "collected"):
        runner._file(stage).unlink()
        runner._write(stage, record="2"*64)
    runner._write("publish", record="2"*64)
    assert inspect(prior)["status"] == "BLOCKED"


def test_new_observation_and_binding_changes(cycle, packet):
    _, _, inspect = cycle
    _, e, pins = packet
    assert inspect(pins=dict(pins, extra_ref="changed"))["status"] == "BLOCKED"
    assert inspect(evidence=dict(e, cert7a={}))["status"] == "BLOCKED"
    deps = dependencies(e)
    args = (deps.candidate, deps.reference, deps.clock, "slot:changed", "slot:two")
    changed = composition.Composition(*args, composition.composition_digest(*args, **identity(e)))
    assert inspect(dependencies=changed)["status"] == "BLOCKED"


@pytest.mark.parametrize(("instant", "expected"), [
    ("2026-11-11T04:12:01.000000Z", "PASS"),
    ("2026-11-11T04:11:59.000000Z", "BLOCKED"),
])
def test_new_clock_observation_keeps_identity_but_cannot_regress(cycle, packet, instant, expected):
    from smart_ads.adapters.storage import InMemoryCellObjectStore
    from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedClockState
    from tests.readiness_ops.test_authenticated_clock import _signed_clock_envelope

    _, prior, inspect = cycle
    evidence = packet[1]
    deps = dependencies(evidence)
    env = _signed_clock_envelope(
        InMemoryCellObjectStore(), ceremony._loc(evidence["registry"]), now_utc=instant, uncertainty_ms=0,
        issued_at_utc="2026-11-11T04:11:00Z", valid_until_utc="2026-11-11T04:15:00Z",
    )
    clock = ResolvedClockState(ceremony._loc(env), ClockAttestation.from_dict(env, require_signed=True), 1000)
    args = (deps.candidate, deps.reference, clock, "slot:one", "slot:two")
    updated = composition.Composition(*args, composition.composition_digest(*args, **identity(evidence)))
    result = inspect(dependencies=updated)
    assert result["status"] == expected and result["effect_authorized"] is False
    if expected == "PASS":
        assert result["ceremony_digest"] == prior["ceremony_digest"]
        assert result["checkpoint"]["composition_digest"] != prior["checkpoint"]["composition_digest"]
