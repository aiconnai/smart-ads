"""Typed uncertain commit and the read-only classification of a CAS whose outcome is unknown.

Runs across the local file runtime, the in-memory SQL model (`pg-fake`), and disposable PostgreSQL 18 (`pg-real`).
"""
from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from tests.d4_runtime._fake_pg import SECRET, FakeDbError
from tests.d4_runtime._harness import Harness, build_harness, constant_clock
from tools.d4_runtime import PostgresProtectedRuntime
from tools.d4_runtime.errors import (
    CommitOutcomeUnknownError,
    ProtectedRuntimeError,
    RuntimeUnavailableError,
)
from tools.d4_runtime.readback import (
    CasOutcome,
    CasReadback,
    classify_cas_outcome,
    observe_cas_readback,
)
from tools.governance.decomposition_runtime import Floor
from tools.runtime_readback import ReadbackObservation, ReadbackOutcome

GENESIS = Floor(0, None, "v:1")


@pytest.fixture
def pgh(tmp_path: Path) -> Harness:
    return build_harness("pg-fake", tmp_path)


@pytest.fixture(params=["local", "pg-fake", "pg-real"])
def harness(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    pg = request.getfixturevalue("pg") if request.param == "pg-real" else None
    return build_harness(request.param, tmp_path, pg=pg)


@pytest.fixture(params=["pg-fake", "pg-real"])
def pg_harness(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    pg = request.getfixturevalue("pg") if request.param == "pg-real" else None
    return build_harness(request.param, tmp_path, pg=pg)


def _proposed(harness: Harness) -> Floor:
    return Floor(1, harness.head_digest, "v:1")


def _classify(harness: Harness, runtime: Any, expected: Floor = GENESIS) -> CasReadback:
    return classify_cas_outcome(runtime, harness.pins.checkpoint_register, expected, _proposed(harness))


class _AmbiguousCommitConnection:
    def __init__(self, inner: Any, state: dict[str, bool], *, applied: bool) -> None:
        self._inner = inner
        self._state = state
        self._applied = applied

    @property
    def autocommit(self) -> Any:
        return self._inner.autocommit

    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        return self._inner.cursor(*args, **kwargs)

    def commit(self) -> None:
        if self._state["armed"]:
            if self._applied:
                self._inner.commit()
            raise FakeDbError("server closed the connection unexpectedly", "08006")
        self._inner.commit()

    def rollback(self) -> None:
        self._inner.rollback()

    def close(self) -> None:
        self._inner.close()


def _runtime_losing_the_ack(pg_harness: Harness, *, applied: bool) -> PostgresProtectedRuntime:
    """Runtime whose COMMIT acknowledgement is lost before (`applied=False`) or after the commit."""
    state = {"armed": False}
    assert pg_harness.connect_runtime is not None
    connect = pg_harness.connect_runtime

    def factory() -> Any:
        return _AmbiguousCommitConnection(connect(), state, applied=applied)

    runtime = PostgresProtectedRuntime(factory, pg_harness.pins, clock_provider=constant_clock())
    state["armed"] = True
    return runtime


class ReadOnlySpy:
    """Forwards to a runtime while recording every attribute the classifier touches."""

    def __init__(self, inner: Any) -> None:
        self._inner, self.touched = inner, []

    def __getattr__(self, name: str) -> Any:
        self.touched.append(name)
        if name == "compare_and_swap":
            raise AssertionError("classification must never call compare_and_swap")
        return getattr(self._inner, name)


class StubRuntime:
    def __init__(self, floor: Any) -> None:
        self.floor = floor

    def read_checkpoint(self, register: str) -> tuple[dict[str, Any], Any]:
        return {"register": register}, self.floor


def test_uncertain_commit_raises_the_typed_error_with_the_fixed_message(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.fail_commit = True
    with pytest.raises(CommitOutcomeUnknownError, match=r"^runtime: commit outcome unknown$") as info:
        pgh.cas(rt, GENESIS, _proposed(pgh))
    assert isinstance(info.value, RuntimeUnavailableError)
    assert SECRET not in str(info.value) and not pgh.server.mutex.locked()


def test_unavailability_before_the_cas_is_not_typed_as_an_uncertain_commit(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.fail_execute = FakeDbError("connection refused", "08001")
    with pytest.raises(RuntimeUnavailableError, match="protected store unavailable") as info:
        pgh.cas(rt, GENESIS, _proposed(pgh))
    assert not isinstance(info.value, CommitOutcomeUnknownError)


@pytest.mark.parametrize(
    ("applied", "outcome", "version"),
    [(False, CasOutcome.NOT_APPLIED, "v:1"), (True, CasOutcome.APPLIED, "v:2")],
)
def test_lost_acknowledgement_is_classified_by_reading_back(
    pg_harness: Harness, applied: bool, outcome: CasOutcome, version: str
) -> None:
    rt = _runtime_losing_the_ack(pg_harness, applied=applied)
    with pytest.raises(CommitOutcomeUnknownError, match="commit outcome unknown"):
        pg_harness.cas(rt, GENESIS, _proposed(pg_harness))
    result = _classify(pg_harness, pg_harness.runtime())
    obs = observe_cas_readback(pg_harness.runtime(), pg_harness.pins.checkpoint_register, GENESIS, _proposed(pg_harness))
    expected_floor = Floor(1, pg_harness.head_digest, version) if applied else GENESIS
    expected_shared = ReadbackOutcome[outcome.name]
    assert result.outcome is outcome
    assert result.readback_outcome is expected_shared
    assert obs == ReadbackObservation(expected_shared, expected_floor)
    assert result.observed == pg_harness.floor() == expected_floor


def test_untouched_floor_is_not_applied(harness: Harness) -> None:
    assert _classify(harness, harness.runtime()) == CasReadback(CasOutcome.NOT_APPLIED, GENESIS)


def test_committed_cas_is_applied_with_the_incremented_version(harness: Harness) -> None:
    rt = harness.runtime()
    assert harness.cas(rt, GENESIS, _proposed(harness)) is True
    assert _classify(harness, rt) == CasReadback(CasOutcome.APPLIED, Floor(1, harness.head_digest, "v:2"))


def test_floor_advanced_by_a_third_party_is_divergent(harness: Harness) -> None:
    other = harness.runtime()
    assert harness.cas(other, GENESIS, _proposed(harness)) is True
    assert harness.cas(other, Floor(1, harness.head_digest, "v:2"), _proposed(harness)) is True
    result = _classify(harness, harness.runtime())
    assert result == CasReadback(CasOutcome.DIVERGENT, Floor(1, harness.head_digest, "v:3"))


@pytest.mark.parametrize(
    ("observed", "outcome"),
    [
        (Floor(0, None, "v:1"), CasOutcome.NOT_APPLIED),
        (Floor(1, "sha256:" + "a" * 64, "v:2"), CasOutcome.APPLIED),
        (Floor(1, "sha256:" + "b" * 64, "v:2"), CasOutcome.DIVERGENT),
        (Floor(2, "sha256:" + "a" * 64, "v:2"), CasOutcome.DIVERGENT),
        (Floor(1, "sha256:" + "a" * 64, "v:1"), CasOutcome.DIVERGENT),
        (Floor(1, "sha256:" + "a" * 64, "v:3"), CasOutcome.DIVERGENT),
        (Floor(0, None, "v:2"), CasOutcome.DIVERGENT),
    ],
)
def test_classification_compares_epoch_digest_and_version(observed: Floor, outcome: CasOutcome) -> None:
    proposed = Floor(1, "sha256:" + "a" * 64, "v:1")
    result = classify_cas_outcome(StubRuntime(observed), "ckpt", GENESIS, proposed)
    assert result == CasReadback(outcome, observed)


@pytest.mark.parametrize("version", ["v:01", "v:0", "v:-1", "1", "v:x", "v: 1", "v:１"])
def test_unparseable_expected_version_can_never_be_applied(version: str) -> None:
    proposed = Floor(1, "sha256:" + "a" * 64, "v:1")
    observed = Floor(1, "sha256:" + "a" * 64, "v:2")
    result = classify_cas_outcome(StubRuntime(observed), "ckpt", Floor(0, None, version), proposed)
    assert result.outcome is CasOutcome.DIVERGENT
    empty = Floor(1, "sha256:" + "a" * 64, "")
    result = classify_cas_outcome(StubRuntime(empty), "ckpt", Floor(0, None, version), proposed)
    assert result.outcome is CasOutcome.DIVERGENT


def test_classification_only_reads_and_never_calls_compare_and_swap(harness: Harness) -> None:
    for prepare in (lambda rt: None, lambda rt: harness.cas(rt, GENESIS, _proposed(harness))):
        rt = harness.runtime()
        prepare(rt)
        before = harness.floor()
        spy = ReadOnlySpy(rt)
        _classify(harness, spy)
        assert spy.touched == ["read_checkpoint"]
        assert harness.floor() == before


def test_classification_on_the_sql_model_issues_no_cas_statement(pg_harness: Harness, monkeypatch) -> None:
    rt = pg_harness.runtime()
    calls: list[tuple[Any, ...]] = []
    monkeypatch.setattr(rt._registers, "cas_floor", lambda **kwargs: calls.append(tuple(kwargs)))
    monkeypatch.setattr(rt, "compare_and_swap", lambda *args: calls.append(args))
    _classify(pg_harness, rt)
    observe_cas_readback(rt, pg_harness.pins.checkpoint_register, GENESIS, _proposed(pg_harness))
    assert calls == []


def test_read_failure_propagates_the_redacted_error_instead_of_a_state(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.fail_execute = FakeDbError("connection refused", "08001")
    with pytest.raises(RuntimeUnavailableError, match="protected store unavailable") as info:
        _classify(pgh, rt)
    assert SECRET not in str(info.value)


def test_wrong_register_propagates_the_runtime_refusal(pg_harness: Harness) -> None:
    with pytest.raises(ProtectedRuntimeError, match="^runtime: register mismatch$"):
        classify_cas_outcome(pg_harness.runtime(), "not-the-register", GENESIS, _proposed(pg_harness))
    with pytest.raises(ProtectedRuntimeError, match="^runtime: register mismatch$"):
        observe_cas_readback(pg_harness.runtime(), "not-the-register", GENESIS, _proposed(pg_harness))


@pytest.mark.parametrize("bad", ["expected", "proposed", "observed"])
def test_non_floor_values_are_refused(bad: str) -> None:
    floors = {"expected": GENESIS, "proposed": Floor(1, "sha256:" + "a" * 64, "v:1"), "observed": GENESIS}
    floors[bad] = (0, None, "v:1")
    with pytest.raises(ProtectedRuntimeError, match="^runtime: invalid Floor$"):
        classify_cas_outcome(StubRuntime(floors["observed"]), "ckpt", floors["expected"], floors["proposed"])


def test_result_is_immutable_and_carries_no_authorization() -> None:
    result = classify_cas_outcome(StubRuntime(GENESIS), "ckpt", GENESIS, Floor(1, "sha256:" + "a" * 64, "v:1"))
    with pytest.raises(FrozenInstanceError, match="cannot assign to field 'outcome'"):
        result.outcome = CasOutcome.APPLIED  # type: ignore[misc]
    assert set(vars(result)) == {"outcome", "observed"}
    assert {member.name for member in CasOutcome} == {"NOT_APPLIED", "APPLIED", "DIVERGENT"}


@pytest.mark.parametrize(
    ("observed", "expected_outcome"),
    [
        (GENESIS, ReadbackOutcome.NOT_APPLIED),
        (Floor(1, "sha256:" + "a" * 64, "v:2"), ReadbackOutcome.APPLIED),
        (Floor(1, "sha256:" + "b" * 64, "v:2"), ReadbackOutcome.DIVERGENT),
    ],
)
def test_observe_cas_readback_delegates_through_shared_contract(
    observed: Floor, expected_outcome: ReadbackOutcome,
) -> None:
    proposed = Floor(1, "sha256:" + "a" * 64, "v:1")
    spy = ReadOnlySpy(StubRuntime(observed))
    obs = observe_cas_readback(spy, "ckpt", GENESIS, proposed)
    assert obs == ReadbackObservation(expected_outcome, observed)
    assert spy.touched == ["read_checkpoint"]
    legacy = classify_cas_outcome(StubRuntime(observed), "ckpt", GENESIS, proposed)
    assert legacy.readback_outcome is expected_outcome
    assert set(vars(legacy)) == {"outcome", "observed"}


@pytest.mark.parametrize("bad", ["expected", "proposed", "observed"])
def test_observe_cas_readback_refuses_non_floor_values(bad: str) -> None:
    floors: dict[str, Any] = {
        "expected": GENESIS,
        "proposed": Floor(1, "sha256:" + "a" * 64, "v:1"),
        "observed": GENESIS,
    }
    floors[bad] = (0, None, "v:1")
    with pytest.raises(ProtectedRuntimeError, match="^runtime: invalid Floor$"):
        observe_cas_readback(StubRuntime(floors["observed"]), "ckpt", floors["expected"], floors["proposed"])
