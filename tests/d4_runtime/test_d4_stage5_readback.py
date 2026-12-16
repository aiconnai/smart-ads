"""Read-only classification of a Stage-5 CAS whose COMMIT acknowledgement was lost."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.d4_runtime._harness import Harness, build_harness, constant_clock
from tests.d4_runtime._stage5 import FORK_1, GENESIS, HEAD_1, HEAD_2, HEAD_3, at, swap
from tests.d4_runtime.test_d4_readback import ReadOnlySpy, _runtime_losing_the_ack
from tools.d4_runtime.errors import CommitOutcomeUnknownError, ProtectedRuntimeError
from tools.d4_runtime.readback import (
    CasOutcome,
    DecompositionCasReadback,
    DecompositionHeadState,
    Stage5Observation,
    classify_decomposition_cas_outcome,
    observe_decomposition_cas_readback,
)
from tools.governance.decomposition_runtime import HEAD, Floor
from tools.governance.locator import make_locator
from tools.runtime_readback import ReadbackObservation, ReadbackOutcome

EMPTY, FIRST = DecompositionHeadState.of(None, 0), DecompositionHeadState.of(HEAD_1, 1)


@pytest.fixture(params=["local", "pg-fake", pytest.param("pg-real", marks=pytest.mark.postgres)])
def harness(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    pg = request.getfixturevalue("pg") if request.param == "pg-real" else None
    return build_harness(request.param, tmp_path, pg)


@pytest.fixture(params=["pg-fake", pytest.param("pg-real", marks=pytest.mark.postgres)])
def pg_harness(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    pg = request.getfixturevalue("pg") if request.param == "pg-real" else None
    return build_harness(request.param, tmp_path, pg)


REGISTER, KEY_HEAD = "decomposition-register", make_locator(HEAD, b"key-state-head")
DIGEST = "sha256:" + "a" * 64
NEXT = Floor(0, None, "v:2")


class _Stub:
    """Runtime whose one coherent observation returns chosen values."""

    def __init__(self, locator: Any, epoch: Any, floor: Any = NEXT, key_head: Any = KEY_HEAD) -> None:
        self.pins = SimpleNamespace(decomposition_head_register=REGISTER)
        self.value = {"decomposition_head_locator": locator, "decomposition_floor_epoch": epoch,
                      "floor": floor, "key_state_head_locator": key_head}

    def observe_coherent_state_and_clock(self) -> dict[str, Any]:
        return self.value


def _classify(runtime: Any, floor: Any = GENESIS, key_head: Any = KEY_HEAD) -> DecompositionCasReadback:
    return classify_decomposition_cas_outcome(
        runtime, REGISTER, EMPTY, FIRST, expected_floor=floor, expected_key_head_locator=key_head)


@pytest.mark.parametrize(("applied", "outcome"), [(False, CasOutcome.NOT_APPLIED), (True, CasOutcome.APPLIED)])
def test_lost_acknowledgement_is_classified_by_one_read(pg_harness: Harness, applied: bool, outcome: CasOutcome) -> None:
    h = pg_harness
    with pytest.raises(CommitOutcomeUnknownError):
        swap(h, _runtime_losing_the_ack(h, applied=applied))
    spy = ReadOnlySpy(h.runtime())
    result = classify_decomposition_cas_outcome(
        spy, h.pins.decomposition_head_register, EMPTY, FIRST,
        expected_floor=GENESIS, expected_key_head_locator=h.head_locator)
    assert spy.touched == ["pins", "observe_coherent_state_and_clock"]
    assert result.outcome is outcome and result.readback_outcome is ReadbackOutcome[outcome.name]
    assert result.observed == Stage5Observation.of(
        FIRST if applied else EMPTY, NEXT if applied else GENESIS, h.head_locator)
    assert result.observed.key_head_locator == h.head_locator


def test_classification_follows_the_registers_on_every_backend(harness: Harness) -> None:
    rt, register = harness.runtime(), harness.pins.decomposition_head_register

    def observe() -> ReadbackObservation[Stage5Observation]:
        return observe_decomposition_cas_readback(
            rt, register, EMPTY, FIRST, expected_floor=GENESIS, expected_key_head_locator=harness.head_locator)
    assert observe() == ReadbackObservation(
        ReadbackOutcome.NOT_APPLIED, Stage5Observation.of(EMPTY, GENESIS, harness.head_locator))
    swap(harness, rt)
    assert observe() == ReadbackObservation(
        ReadbackOutcome.APPLIED, Stage5Observation.of(FIRST, NEXT, harness.head_locator))
    swap(harness, rt, floor=NEXT, old=HEAD_1, old_epoch=1, new=HEAD_2)
    superseded = observe()
    assert superseded.outcome is ReadbackOutcome.DIVERGENT
    assert superseded.evidence.decomposition == DecompositionHeadState.of(HEAD_2, 2)


def test_a_floor_advance_after_the_publication_is_divergent(harness: Harness) -> None:
    rt, head = harness.runtime(), harness.head_digest
    swap(harness, rt)
    assert harness.cas(rt, NEXT, Floor(1, head, "v:2")) is True
    result = classify_decomposition_cas_outcome(
        rt, harness.pins.decomposition_head_register, EMPTY, FIRST,
        expected_floor=GENESIS, expected_key_head_locator=harness.head_locator)
    assert result.outcome is CasOutcome.DIVERGENT
    assert result.observed == Stage5Observation.of(FIRST, Floor(1, head, "v:3"), harness.head_locator)


@pytest.mark.parametrize("observed", [(FORK_1, 1), (HEAD_1, 2), (HEAD_3, 3)])
def test_any_other_head_or_epoch_is_divergent(observed: tuple[Any, int]) -> None:
    assert _classify(_Stub(*observed)).outcome is CasOutcome.DIVERGENT


@pytest.mark.parametrize(("changed", "floor"), [
    ({"floor": Floor(0, None, "v:1")}, GENESIS),  # the version did not move with the head
    ({"floor": Floor(0, None, "v:3")}, GENESIS),
    ({"floor": Floor(1, DIGEST, "v:2")}, GENESIS),
    ({"floor": Floor(1, "sha256:" + "b" * 64, "v:2")}, Floor(1, DIGEST, "v:1")),
    ({"key_head": make_locator(HEAD, b"newer-key-state-head")}, GENESIS),
], ids=["version-unmoved", "version-skipped", "floor-epoch", "floor-digest", "key-head"])
def test_a_published_head_with_another_floor_or_key_head_is_divergent(changed: dict[str, Any], floor: Floor) -> None:
    assert _classify(_Stub(HEAD_1, 1, **changed), floor).outcome is CasOutcome.DIVERGENT


@pytest.mark.parametrize("changed", [{"floor": NEXT}, {"key_head": make_locator(HEAD, b"newer-key-state-head")}])
def test_an_unchanged_stage5_head_with_another_floor_or_key_head_is_divergent(changed: dict[str, Any]) -> None:
    assert _classify(_Stub(None, 0, GENESIS)).outcome is CasOutcome.NOT_APPLIED
    assert _classify(_Stub(None, 0, **{"floor": GENESIS, **changed})).outcome is CasOutcome.DIVERGENT


def test_an_unparseable_expected_version_is_never_applied() -> None:
    assert _classify(_Stub(HEAD_1, 1), Floor(0, None, "v:01")).outcome is CasOutcome.DIVERGENT


@pytest.mark.parametrize("pair", [
    (None, 1), (HEAD_1, 0), (HEAD_1, True), (HEAD_1, "1"), ({}, 1), (make_locator(HEAD, b"wrong-type"), 1), (None, -1),
])
def test_malformed_register_values_raise_instead_of_becoming_an_outcome(pair: tuple[Any, Any]) -> None:
    with pytest.raises(ProtectedRuntimeError, match="invalid decomposition head state"):
        DecompositionHeadState.of(*pair)
    with pytest.raises(ProtectedRuntimeError, match="invalid decomposition head state"):
        _classify(_Stub(*pair))


@pytest.mark.parametrize("floor", [(0, None, "v:1"), None, Floor(0, DIGEST, "v:1"), Floor(1, "nope", "v:1")])
def test_malformed_floors_are_refused_on_both_sides(floor: Any) -> None:
    with pytest.raises(ProtectedRuntimeError, match="^runtime: invalid Floor$"):
        _classify(_Stub(None, 0), floor)
    with pytest.raises(ProtectedRuntimeError, match="^runtime: invalid Floor$"):
        _classify(_Stub(None, 0, floor))


@pytest.mark.parametrize("key_head", [None, {}, HEAD_1])
def test_malformed_key_heads_are_refused_on_both_sides(key_head: Any) -> None:
    with pytest.raises(ProtectedRuntimeError, match="invalid key-state head locator"):
        _classify(_Stub(None, 0), key_head=key_head)
    with pytest.raises(ProtectedRuntimeError, match="invalid key-state head locator"):
        _classify(_Stub(None, 0, key_head=key_head))


def test_inputs_must_describe_one_single_step_of_this_installation() -> None:
    joint = dict(expected_floor=GENESIS, expected_key_head_locator=KEY_HEAD)
    with pytest.raises(ProtectedRuntimeError, match="non-monotonic"):
        classify_decomposition_cas_outcome(_Stub(None, 0), REGISTER, EMPTY, DecompositionHeadState.of(HEAD_2, 2), **joint)
    for pair in (((None, 0), FIRST), (EMPTY, (HEAD_1, 1))):
        with pytest.raises(ProtectedRuntimeError, match="invalid decomposition head state"):
            classify_decomposition_cas_outcome(_Stub(None, 0), REGISTER, *pair, **joint)
    with pytest.raises(ProtectedRuntimeError, match="^runtime: register mismatch$"):
        classify_decomposition_cas_outcome(_Stub(None, 0), "another-register", EMPTY, FIRST, **joint)


def test_a_regressed_clock_yields_no_outcome(harness: Harness) -> None:
    with pytest.raises(ValueError, match="clock"):
        classify_decomposition_cas_outcome(
            harness.runtime(constant_clock(at(0))), harness.pins.decomposition_head_register, EMPTY, FIRST,
            expected_floor=GENESIS, expected_key_head_locator=harness.head_locator)
