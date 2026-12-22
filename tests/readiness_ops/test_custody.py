from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from tests.readiness_ops.test_ceremony_identity import cycle, setup, packet, role_keys
from tools.readiness_ops.custody import assess, Lease, SimulatedCustody


def _race(operation):
    barrier = Barrier(2)

    def attempt():
        barrier.wait(timeout=10)
        try:
            return operation()
        except ValueError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(2)))
    assert outcomes.count(False) == 1
    return next(item for item in outcomes if item is not False)


def test_supervisor_race_and_restarted_writer(cycle):
    _, initial, inspect = cycle
    service = SimulatedCustody()
    first = initial["checkpoint_digest"]
    old = _race(lambda: service.enroll(initial, first))
    current = _race(lambda: service.replace(old, first))
    assert current.generation == 2
    sealed = inspect()
    tip = sealed["checkpoint_digest"]
    for invalid in (old, Lease(2), None):
        with pytest.raises(ValueError):
            service.write(invalid, first, "stale")
        with pytest.raises(ValueError):
            service.advance(invalid, sealed, tip)
    service.write(current, first, "one")
    _race(lambda: service.advance(current, sealed, tip))
    with pytest.raises(ValueError):
        service.write(current, first, "replay")
    with pytest.raises(ValueError):
        service.replace(current, first)
    service.write(current, tip, "two")
    assert service.markers == ("one", "two")
    assert assess(initial["checkpoint"], tip)["status"] == "BLOCKED"
    assert assess(sealed["checkpoint"], tip)["status"] == "PASS"


def test_loss_requires_explicit_reacquisition(cycle):
    _, initial, inspect = cycle
    service = SimulatedCustody()
    first = initial["checkpoint_digest"]
    sealed = inspect()
    lease = service.enroll(initial, first)
    initial["checkpoint"]["members"]["mutated"] = "f" * 64
    assert assess(initial["checkpoint"], first)["status"] == "BLOCKED"
    service.set_available(False)
    with pytest.raises(ValueError):
        service.replace(lease, first)
    for available in (False, True):
        service.set_available(available)
        with pytest.raises(ValueError):
            service.write(lease, first, "lost")
        with pytest.raises(ValueError):
            service.advance(lease, sealed, sealed["checkpoint_digest"])
    new = service.replace(lease, first)
    service.write(new, first, "recovered")
    assert service.markers == ("recovered",)


def test_anchors_and_no_reset(cycle):
    _, initial, inspect = cycle
    sealed = inspect()
    first = initial["checkpoint_digest"]
    service = SimulatedCustody()
    with pytest.raises(ValueError):
        service.enroll(initial, sealed["checkpoint_digest"])
    with pytest.raises(ValueError):
        service.enroll(sealed, sealed["checkpoint_digest"])
    lease = service.enroll(initial, first)
    service.advance(lease, sealed, sealed["checkpoint_digest"])
    with pytest.raises(ValueError):
        service.enroll(initial, first)
    with pytest.raises(ValueError):
        service.advance(lease, initial, first)
