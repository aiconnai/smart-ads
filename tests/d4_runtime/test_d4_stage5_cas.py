"""Stage-5 `compare_and_swap_decomposition_head`: one contract on every backend.

`harness` runs each case on the local file runtime (reference behaviour), on the in-memory SQL
model and, when opted in, on a disposable PostgreSQL. `pgh` covers what only the PostgreSQL
adapter has: transaction order, redaction and the missing-migration failure.
"""
from __future__ import annotations

import copy
from pathlib import Path
import threading
from typing import Any

import pytest

from smart_ads.contracts.scalars import ClosedValidationError
from tests.d4_runtime._fake_pg import SECRET, FakeDbError
from tests.d4_runtime._harness import NOW, Harness, build_harness, constant_clock
from tests.d4_runtime._stage5 import (
    FORK_1,
    GENESIS,
    HEAD_1,
    HEAD_2,
    HEAD_3,
    at,
    raised_while_handling,
    recording_runtime,
    rendered,
    state,
    swap,
)
from tests.governance._decomposition_b2_fixtures import (
    DEFAULT_ISSUED,
    DEFAULT_NOW,
    make_sample_source_and_entries,
    make_sequence_clock_provider,
)
from tests.governance.test_decomposition_head_and_b2_cli import _put_head, _put_manifest
from tools.d4_runtime import NotInstalledError, ProtectedRuntimeError, RuntimeUnavailableError
from tools.d4_runtime.errors import DOMAIN_ERRORS, CommitOutcomeUnknownError
from tools.d4_runtime.registers import CallerCallbackError, DecompositionCas, PostgresRegisters
from tools.governance.decomposition_head import verify_decomposition_head
from tools.governance.decomposition_runtime import HEAD, ClockInterval, Floor, require
from tools.governance.jcs import canonicalize
from tools.governance.locator import make_locator

STAGES = ["post_lock_check", "recheck_freshness_and_authority"]
BACKENDS = ["local", "pg-fake", pytest.param("pg-real", marks=pytest.mark.postgres)]


@pytest.fixture(params=BACKENDS)
def harness(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    pg = request.getfixturevalue("pg") if request.param == "pg-real" else None
    return build_harness(request.param, tmp_path, pg)


@pytest.fixture
def pgh(tmp_path: Path) -> Harness:
    return build_harness("pg-fake", tmp_path)


# -- contract shared by the three backends -----------------------------------------------------
def test_genesis_then_advance_moves_head_epoch_and_floor_version_together(harness: Harness) -> None:
    rt = harness.runtime()
    result = swap(harness, rt)
    assert result == {
        "swapped": True, "authority_mode": rt.AUTHORITY_MODE, "clock_mode": rt.clock_mode, "cas_version": "v:2",
        "observed_clock": {"lower_utc": NOW.lower_utc, "upper_utc": NOW.upper_utc},
        "decomposition_head_locator": HEAD_1, "decomposition_floor_epoch": 1,
    }
    assert state(harness) == (Floor(0, None, "v:2"), (HEAD_1, 1))
    assert swap(harness, rt, floor=Floor(0, None, "v:2"), old=HEAD_1, old_epoch=1, new=HEAD_2)["cas_version"] == "v:3"
    assert state(harness) == (Floor(0, None, "v:3"), (HEAD_2, 2))


@pytest.mark.parametrize("stale", [
    {"floor": Floor(0, None, "v:1")},
    {"floor": Floor(0, None, "v:3")},
    {"floor": Floor(1, "sha256:" + "1" * 64, "v:2")},
    {"key_head": make_locator(HEAD, b"some-other-key-state-head")},
    {"old": FORK_1},
    {"old": None},
    {"old": None, "old_epoch": 0, "new": FORK_1},   # same-epoch fork of the published head
    {"old": None, "old_epoch": 0, "new": HEAD_1},   # replay of a CAS that already committed
    {"old": HEAD_2, "old_epoch": 2, "new": HEAD_3},  # skips epoch 2
], ids=["old-version", "future-version", "floor-epoch", "key-head", "stage5-head", "stage5-null",
        "fork", "replay", "gap"])
def test_any_stale_expectation_is_a_conflict_and_writes_nothing(harness: Harness, stale: dict[str, Any]) -> None:
    rt = harness.runtime()
    swap(harness, rt)
    before = state(harness)
    called: list[str] = []
    args = {"floor": Floor(0, None, "v:2"), "old": HEAD_1, "old_epoch": 1, "new": HEAD_2, **stale}
    with pytest.raises(ValueError, match="protected CAS conflict on decomposition head or floor"):
        swap(harness, rt, post_lock_check=lambda *_: called.append("check"), **args)
    assert state(harness) == before == (Floor(0, None, "v:2"), (HEAD_1, 1))
    assert called == []


def test_rollback_to_an_older_head_is_a_conflict(harness: Harness) -> None:
    rt = harness.runtime()
    swap(harness, rt)
    swap(harness, rt, floor=Floor(0, None, "v:2"), old=HEAD_1, old_epoch=1, new=HEAD_2)
    with pytest.raises(ValueError, match="CAS conflict"):
        swap(harness, rt, floor=Floor(0, None, "v:3"), old=None, old_epoch=0, new=HEAD_1)
    assert state(harness) == (Floor(0, None, "v:3"), (HEAD_2, 2))


@pytest.mark.parametrize("bad", [
    {"new_epoch": 2}, {"new_epoch": 0}, {"old_epoch": -1}, {"old_epoch": True, "new_epoch": 2},
    {"new": make_locator(HEAD, b"wrong-artifact-type")}, {"new": {}}, {"new": None},
])
def test_invalid_arguments_are_rejected_and_write_nothing(harness: Harness, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        swap(harness, harness.runtime(), **bad)
    assert state(harness) == (GENESIS, (None, 0))


def test_floor_cas_and_stage5_cas_invalidate_each_other(harness: Harness) -> None:
    rt, head = harness.runtime(), harness.head_digest
    swap(harness, rt)
    assert harness.cas(rt, GENESIS, Floor(1, head, "v:1")) is False
    assert harness.cas(rt, Floor(0, None, "v:2"), Floor(1, head, "v:2")) is True
    with pytest.raises(ValueError, match="CAS conflict"):
        swap(harness, rt, floor=Floor(0, None, "v:2"), old=HEAD_1, old_epoch=1, new=HEAD_2)
    swap(harness, rt, floor=Floor(1, head, "v:3"), old=HEAD_1, old_epoch=1, new=HEAD_2)
    assert state(harness) == (Floor(1, head, "v:4"), (HEAD_2, 2))


def test_callbacks_get_the_locked_state_and_two_clock_samples(harness: Harness) -> None:
    rt = harness.runtime(make_sequence_clock_provider([at(5), at(7)]))
    seen: list[Any] = []

    def check(locked: dict[str, Any], clock: ClockInterval) -> None:
        seen.append((copy.deepcopy(locked), clock))
        locked["floor"]["version"], locked["decomposition_floor_epoch"] = "v:99", 99  # detached copy
    result = swap(harness, rt, post_lock_check=check, recheck_freshness_and_authority=seen.append)
    (locked, first), final = seen
    assert (first, final) == (at(5), at(7))
    assert locked["floor"] == {"epoch": 0, "head_digest": None, "seq": 1, "version": "v:1"}
    assert locked["key_state_head_locator"] == harness.head_locator and locked["key_state_head_epoch"] == 1
    assert locked["checkpoint_locator"] == harness.checkpoint_locator
    assert (locked["decomposition_head_locator"], locked["decomposition_floor_epoch"]) == (None, 0)
    assert locked["allow_synthetic_dispositions"] is True and locked["last_clock_lower_utc"] == DEFAULT_NOW
    assert result["cas_version"] == "v:2" and result["observed_clock"]["lower_utc"] == at(7).lower_utc
    with pytest.raises(ValueError, match="persisted"):  # the final sample became the watermark
        harness.runtime(constant_clock(at(6))).authenticated_clock()


def test_locked_state_has_the_same_keys_as_the_local_runtime(tmp_path: Path) -> None:
    keys = {}
    for backend in ("local", "pg-fake"):
        (tmp_path / backend).mkdir()
        h = build_harness(backend, tmp_path / backend)
        swap(h, h.runtime(), post_lock_check=lambda locked, _, name=backend: keys.setdefault(name, set(locked)))
    assert keys["pg-fake"] == keys["local"] - {"$schema"}


@pytest.mark.parametrize("stage", STAGES)
def test_a_callback_rejection_keeps_its_text_and_writes_nothing(harness: Harness, stage: str) -> None:
    def fail(*_: Any) -> None:
        raise ClosedValidationError("caller: proof is stale")
    rt = harness.runtime()
    with pytest.raises(ValueError, match="^caller: proof is stale$"):
        swap(harness, rt, **{stage: fail})
    assert state(harness) == (GENESIS, (None, 0))
    swap(harness, rt)  # the lock was released
    assert state(harness)[1] == (HEAD_1, 1)


@pytest.mark.parametrize("stage", STAGES)
def test_a_governance_verifier_rejection_keeps_its_text(harness: Harness, stage: str) -> None:
    with pytest.raises(ValueError, match="proof is stale$"):  # a plain ValueError raised by the verifier code
        swap(harness, harness.runtime(), **{stage: lambda *_: require(False, "proof is stale")})
    assert state(harness) == (GENESIS, (None, 0))


def test_clock_regression_between_the_two_samples_writes_nothing(harness: Harness) -> None:
    rt = harness.runtime(make_sequence_clock_provider([at(9), at(8)]))
    with pytest.raises(ValueError, match="moved backwards"):
        swap(harness, rt)
    assert state(harness) == (GENESIS, (None, 0))


def test_clock_behind_the_persisted_watermark_writes_nothing(harness: Harness) -> None:
    with pytest.raises(ValueError, match="persisted"):
        swap(harness, harness.runtime(constant_clock(at(0))))
    assert state(harness) == (GENESIS, (None, 0))


def test_concurrent_publishers_of_different_heads_have_exactly_one_winner(harness: Harness) -> None:
    heads = [make_locator(HEAD_1["artifact_type"], f"candidate-{n}".encode()) for n in range(6)]
    runtimes, barrier = [harness.runtime() for _ in heads], threading.Barrier(len(heads))
    won: list[dict[str, Any]] = []
    lost: list[str] = []

    def work(rt: Any, head: dict[str, Any]) -> None:
        barrier.wait(timeout=30)
        try:
            won.append(swap(harness, rt, new=head)["decomposition_head_locator"])
        except BaseException as exc:  # noqa: BLE001 - compared below
            lost.append(str(exc))
    threads = [threading.Thread(target=work, args=pair) for pair in zip(runtimes, heads)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert len(won) == 1
    assert lost == ["runtime: protected CAS conflict on decomposition head or floor"] * (len(heads) - 1)
    assert state(harness) == (Floor(0, None, "v:2"), (won[0], 1))


# -- end to end with tools/governance/decomposition_head.py --------------------------------------
def _verify(h: Harness, runtime: Any, source: Any, head: dict[str, Any], *, advance: bool) -> dict[str, Any]:
    return verify_decomposition_head(
        mode="d4-tip", store=h.world["store"], head_locator=head, source=source, runtime=runtime, pins=h.pins,
        adr_bytes=h.world["adr_bytes"], inventory_locator=h.world["inventory"][1], advance_cas=advance,
        allow_synthetic_dispositions=True,
    )


def test_signed_heads_publish_end_to_end_and_authorize_no_effect(harness: Harness) -> None:
    h, world, rt = harness, harness.world, harness.runtime()
    floor = Floor(1, h.head_digest, "v:2")
    assert h.cas(rt, GENESIS, Floor(1, h.head_digest, "v:1")) is True
    source, entries = make_sample_source_and_entries()
    _, man1 = _put_manifest(world, source, entries, generated_at=DEFAULT_ISSUED)
    _, head1 = _put_head(world, man1, updated_at_utc=DEFAULT_ISSUED, update_kind="genesis")

    dry = _verify(h, rt, source, head1, advance=False)
    assert dry["cas_swapped"] is False and state(h) == (floor, (None, 0))
    out = _verify(h, rt, source, head1, advance=True)
    assert (out["cas_swapped"], out["cas_version"], out["decomposition_floor_epoch"]) == (True, "v:3", 1)
    assert out["effect_authorized"] is False and out["authority_mode"] == rt.AUTHORITY_MODE
    assert out["post_cas_observation"]["status"] == "MATCHED"
    assert state(h) == (Floor(1, h.head_digest, "v:3"), (head1, 1))
    with pytest.raises(ValueError, match="CAS conflict"):
        _verify(h, rt, source, head1, advance=True)

    entries[0]["preserved_invariants"] = ["fail_closed", "v2"]
    _, man2 = _put_manifest(
        world, source, entries, generated_at=DEFAULT_NOW, supersedes_loc=man1, correction_reason="c2")
    _, head2 = _put_head(world, man2, updated_at_utc=DEFAULT_NOW, update_kind="correction", previous_head_loc=head1)
    expired = ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z")
    with pytest.raises(ValueError, match="stale"):  # proofs expire between verification and the lock
        _verify(h, h.runtime(make_sequence_clock_provider([NOW, expired])), source, head2, advance=True)
    with pytest.raises(ValueError, match="stale"):  # and between the two samples under the lock
        _verify(h, h.runtime(make_sequence_clock_provider([NOW, NOW, expired])), source, head2, advance=True)
    assert state(h) == (Floor(1, h.head_digest, "v:3"), (head1, 1))

    out2 = _verify(h, rt, source, head2, advance=True)
    assert (out2["head_chain_length"], out2["decomposition_floor_epoch"], out2["cas_version"]) == (2, 2, "v:4")
    assert state(h) == (Floor(1, h.head_digest, "v:4"), (head2, 2))
    assert _verify(h, h.runtime(), source, head2, advance=False)["cas_swapped"] is False
    with pytest.raises(ValueError, match="rollback"):
        _verify(h, h.runtime(), source, head1, advance=False)


# -- the SQL function behind the adapter's own clock checks ----------------------------------------
INVALID_CLOCKS = [
    "2026-09-31T00:00:00Z", "2027-02-30T00:00:00Z", "2027-02-29T00:00:00Z", "2027-13-01T00:00:00Z",
    "2027-01-01T24:00:00Z", "2027-01-01T00:00:60Z", "2027-01-01T00:00:00.000000Z", "2027-02-30T00:00:00.000000Z",
    "2027-01-01T00:00:00+00", "2027-01-01T00:00:00Z\n", "infinity",
    "2026-02-30T00:00:00.000000Z", "2026-02-30T00:00:00Z",  # these also precede the stored watermark
]


@pytest.mark.parametrize("clock", [*INVALID_CLOCKS, "2028-02-29T23:59:59Z"])
@pytest.mark.parametrize("backend", BACKENDS[1:])
def test_the_stage5_sql_never_stores_an_impossible_clock(
    request: pytest.FixtureRequest, tmp_path: Path, backend: str, clock: str,
) -> None:
    h = build_harness(backend, tmp_path, request.getfixturevalue("pg") if backend == "pg-real" else None)
    pins, text = h.pins, lambda locator: canonicalize(locator).decode()
    cas = DecompositionCas(
        decomposition_head_register=pins.decomposition_head_register, checkpoint_register=pins.checkpoint_register,
        head_register=pins.head_register, old_floor=(0, None, "v:1"), expected_head_locator=text(h.head_locator),
        old_decomposition_head_locator=None, old_decomposition_floor_epoch=0,
        new_decomposition_head_locator=text(HEAD_1), new_decomposition_floor_epoch=1, clock_lower=clock, entity_ref="x",
    )
    registers = PostgresRegisters(h.connect_runtime)
    if clock not in INVALID_CLOCKS:
        assert registers.cas_decomposition_head(pins.installation_authority, pins.cell_id, lambda _: cas) is True
        return
    with pytest.raises(ProtectedRuntimeError, match="^" + DOMAIN_ERRORS["SAD08"] + "$"):
        registers.cas_decomposition_head(pins.installation_authority, pins.cell_id, lambda _: cas)
    assert state(h) == (GENESIS, (None, 0))
    h.runtime().authenticated_clock()  # the stored watermark is still readable


# -- PostgreSQL adapter only -------------------------------------------------------------------
@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize("error", [
    FakeDbError("connection failed", "08006"), OSError(f"dsn password={SECRET}"), RuntimeError(SECRET), KeyError(SECRET),
    ValueError(f"invalid port in dsn: {SECRET}"),  # exactly ValueError, but not from a verifier
    UnicodeDecodeError("utf-8", SECRET.encode(), 0, 1, SECRET),  # a ValueError subclass that quotes its input
], ids=lambda error: type(error).__name__)
def test_other_callback_exceptions_are_redacted_and_write_nothing(pgh: Harness, stage: str, error: Exception) -> None:
    def fail(*_: Any) -> None:
        raise error
    with pytest.raises(CallerCallbackError) as info:
        swap(pgh, pgh.runtime(), **{stage: fail})
    assert str(info.value) == f"runtime: Stage-5 verification callback failed ({type(error).__name__})"
    assert isinstance(info.value, ProtectedRuntimeError) and SECRET not in rendered(info.value)
    assert not pgh.server.mutex.locked() and state(pgh) == (GENESIS, (None, 0))


@pytest.mark.parametrize("stage", STAGES)
def test_a_rejection_drops_the_driver_error_it_was_chained_to(pgh: Harness, stage: str) -> None:
    def fail(*_: Any) -> None:
        raise ClosedValidationError("caller: proof is stale") from FakeDbError("connection failed")
    with pytest.raises(CallerCallbackError, match="^caller: proof is stale$") as info:
        swap(pgh, pgh.runtime(), **{stage: fail})
    assert SECRET not in rendered(info.value)
    assert info.value.__cause__ is None and info.value.__context__ is None


@pytest.mark.parametrize("stage", STAGES)
def test_text_that_the_standard_library_quotes_is_redacted(pgh: Harness, stage: str) -> None:
    with pytest.raises(CallerCallbackError, match=r"callback failed \(ValueError\)$") as info:
        swap(pgh, pgh.runtime(), **{stage: lambda *_: int(SECRET)})
    assert SECRET not in rendered(info.value) and info.value.__context__ is None


class _AdapterError(NotInstalledError):
    """An adapter error that cannot be rebuilt from its message."""

    def __init__(self, code: int, *, detail: str) -> None:
        super().__init__(f"runtime: {detail}")
        self.code = code


@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize("explicit", [True, False], ids=["cause", "context"])
def test_an_adapter_error_raised_by_a_callback_keeps_its_type_but_not_its_chain(
    pgh: Harness, stage: str, explicit: bool,
) -> None:
    error = _AdapterError(7, detail="installation pins mismatch")
    error.add_note(f"dsn password={SECRET}")

    def fail(*_: Any) -> None:
        try:
            raise FakeDbError("connection failed", "08006")
        except FakeDbError as exc:
            if explicit:
                raise error from exc
            raise error
    with pytest.raises(_AdapterError, match="^runtime: installation pins mismatch$") as info:
        swap(pgh, pgh.runtime(), **{stage: fail})
    assert info.value is error and error.code == 7
    assert error.__cause__ is None and error.__context__ is None and SECRET not in rendered(error)
    assert state(pgh) == (GENESIS, (None, 0))


OUTER = "outer-handler-secret"


@pytest.mark.parametrize("harness", BACKENDS[1:], indirect=True)
@pytest.mark.parametrize("stage", STAGES)
@pytest.mark.parametrize("error,kind,message", [
    (ValueError(SECRET), CallerCallbackError, "runtime: Stage-5 verification callback failed (ValueError)"),
    (ClosedValidationError("caller: proof is stale"), CallerCallbackError, "caller: proof is stale"),
    (NotInstalledError("runtime: pins mismatch"), NotInstalledError, "runtime: pins mismatch"),
], ids=["redacted", "rejection", "adapter-error"])
def test_a_callback_failure_never_shows_the_exception_its_caller_is_handling(
    harness: Harness, stage: str, error: Exception, kind: type[Exception], message: str,
) -> None:
    def fail(*_: Any) -> None:
        try:
            raise FakeDbError("connection failed", "08006")
        except FakeDbError as exc:
            raise error from exc
    rt = harness.runtime()
    raised = raised_while_handling(OUTER, kind, lambda: swap(harness, rt, **{stage: fail}))
    assert type(raised) is kind and str(raised) == message
    assert raised.__cause__ is None and raised.__context__ is None
    assert OUTER not in rendered(raised) and SECRET not in rendered(raised)
    assert state(harness) == (GENESIS, (None, 0))
    swap(harness, rt)  # the lock was released
    assert state(harness)[1] == (HEAD_1, 1)


@pytest.mark.parametrize("handling", [False, True], ids=["plain", "in-handler"])
@pytest.mark.parametrize("failing_sample", [1, 2])
@pytest.mark.parametrize("failure,message", [
    ("raises", "runtime: authenticated clock unavailable"),
    ("malformed", "runtime: malformed authenticated clock interval"),
])
def test_a_failing_clock_sample_drops_the_provider_error_and_writes_nothing(
    pgh: Harness, failing_sample: int, failure: str, message: str, handling: bool,
) -> None:
    samples: list[int] = []
    checked: list[str] = []

    def provider() -> ClockInterval:
        samples.append(1)
        if len(samples) < failing_sample:
            return NOW
        if failure == "malformed":
            return ClockInterval(SECRET, SECRET)
        error = RuntimeError(f"clock dsn password={SECRET}")
        error.add_note(SECRET)
        raise error from OSError(SECRET)
    rt = pgh.runtime(provider)
    rows = copy.deepcopy(pgh.server.rows)

    def attempt() -> None:
        swap(pgh, rt, post_lock_check=lambda *_: checked.append("check"),
             recheck_freshness_and_authority=lambda _: checked.append("recheck"))
    if handling:
        raised = raised_while_handling(OUTER, ProtectedRuntimeError, attempt)
    else:
        with pytest.raises(ProtectedRuntimeError) as info:
            attempt()
        raised = info.value
    assert str(raised) == message and len(samples) == failing_sample
    assert checked == ["check"] * (failing_sample - 1)
    assert raised.__cause__ is None and raised.__context__ is None
    assert SECRET not in rendered(raised) and OUTER not in rendered(raised)
    assert pgh.server.rows == rows and not pgh.server.mutex.locked()
    assert state(pgh) == (GENESIS, (None, 0))


def test_driver_and_connection_errors_leave_the_adapter_without_a_chain(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.fail_execute = FakeDbError("connection reset", "08006")
    raised = [raised_while_handling(OUTER, RuntimeUnavailableError, lambda: swap(pgh, rt))]
    pgh.server.fail_execute, pgh.server.fail_commit = None, True
    raised.append(raised_while_handling(OUTER, CommitOutcomeUnknownError, lambda: swap(pgh, rt)))
    pgh.server.fail_commit = False

    def refuse() -> Any:
        raise OSError(f"dsn password={SECRET}")
    rt._registers._factory = refuse
    raised.append(raised_while_handling(OUTER, RuntimeUnavailableError, lambda: swap(pgh, rt)))
    for error in raised:
        assert error.__cause__ is None and error.__context__ is None
        assert OUTER not in rendered(error) and SECRET not in rendered(error)
    assert state(pgh) == (GENESIS, (None, 0))


def test_verification_and_both_clock_samples_run_between_the_lock_and_the_commit(pgh: Harness) -> None:
    events = pgh.server.events

    def provider() -> ClockInterval:
        events.append("clock")
        return NOW
    rt = pgh.runtime(provider)
    events.clear()
    swap(pgh, rt, post_lock_check=lambda *_: events.append("check"),
         recheck_freshness_and_authority=lambda _: events.append("recheck"))
    assert events == ["lock", "clock", "check", "clock", "recheck", "stage5-cas", "commit"]


def test_a_floor_cas_waits_while_the_stage5_verification_runs(pgh: Harness) -> None:
    other, outcome, seen = pgh.runtime(), {}, {}
    thread = threading.Thread(
        target=lambda: outcome.setdefault("ok", pgh.cas(other, GENESIS, Floor(1, pgh.head_digest, "v:1"))))

    def check(*_: Any) -> None:
        thread.start()
        thread.join(timeout=0.4)
        seen["blocked"] = thread.is_alive()
    swap(pgh, pgh.runtime(), post_lock_check=check)
    thread.join(timeout=10)
    assert seen["blocked"] is True and outcome == {"ok": False}
    assert state(pgh) == (Floor(0, None, "v:2"), (HEAD_1, 1))


def test_missing_migration_fails_closed_and_leaves_the_floor_cas_working(pgh: Harness) -> None:
    pgh.server.stage5_installed = False
    rt = pgh.runtime()
    with pytest.raises(NotInstalledError, match="002_decomposition_head.sql"):
        swap(pgh, rt)
    assert pgh.cas(rt, GENESIS, Floor(1, pgh.head_digest, "v:1")) is True


def test_invalid_arguments_never_open_a_connection(pgh: Harness) -> None:
    rt, opened = pgh.runtime(), pgh.server.opened
    for bad in ({"floor": "v:1"}, {"new_epoch": 5}, {"new": {}}, {"key_head": {"x": object()}}):
        with pytest.raises(ProtectedRuntimeError):
            swap(pgh, rt, **bad)
    assert pgh.server.opened == opened


def test_a_false_result_from_the_sql_function_is_a_conflict_not_a_success(pgh: Harness, monkeypatch) -> None:
    rt = pgh.runtime()
    monkeypatch.setattr(rt._registers, "cas_decomposition_head", lambda *_: False)
    with pytest.raises(ProtectedRuntimeError, match="CAS conflict"):
        swap(pgh, rt)


def test_pins_are_rechecked_under_the_stage5_lock(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.rows[(pgh.pins.installation_authority, pgh.pins.cell_id)]["config_bytes"] += b" "
    with pytest.raises(NotInstalledError, match="configuration digest"):
        swap(pgh, rt)


def test_driver_errors_are_redacted_and_a_lost_commit_is_typed(pgh: Harness) -> None:
    rt = pgh.runtime()
    pgh.server.fail_execute = FakeDbError("connection reset", "08006")
    with pytest.raises(RuntimeUnavailableError, match="08006") as info:
        swap(pgh, rt)
    assert SECRET not in str(info.value)
    pgh.server.fail_execute, pgh.server.fail_commit = None, True
    with pytest.raises(CommitOutcomeUnknownError, match="^runtime: commit outcome unknown$"):
        swap(pgh, rt)
    pgh.server.fail_commit = False
    assert not pgh.server.mutex.locked() and state(pgh) == (GENESIS, (None, 0))


def test_interrupt_notes_are_stripped_and_cas_rolls_back(pgh: Harness) -> None:
    def boom(*_: Any) -> None:
        err = KeyboardInterrupt("stop")
        err.add_note(f"secret={SECRET}")
        raise err

    for hook in ("post_lock_check", "recheck_freshness_and_authority"):
        rt = pgh.runtime()
        raised = raised_while_handling(OUTER, KeyboardInterrupt, lambda: swap(pgh, rt, **{hook: boom}))
        assert raised.__cause__ is None and raised.__context__ is None
        assert getattr(raised, "__notes__", None) is None
        assert SECRET not in rendered(raised) and OUTER not in rendered(raised)
        assert state(pgh) == (GENESIS, (None, 0))

    recorder_rt = recording_runtime(pgh, lambda *_: boom())
    raised_rec = raised_while_handling(OUTER, KeyboardInterrupt, lambda: swap(pgh, recorder_rt))
    assert raised_rec.__cause__ is None and raised_rec.__context__ is None
    assert getattr(raised_rec, "__notes__", None) is None
    assert SECRET not in rendered(raised_rec) and OUTER not in rendered(raised_rec)
    assert state(pgh) == (GENESIS, (None, 0))

    def boom_group(*_: Any) -> None:
        inner = KeyboardInterrupt("stop")
        inner.add_note(f"secret={SECRET}")
        grp = BaseExceptionGroup("grouped", [inner])
        grp.add_note(f"group={SECRET}")
        raise grp

    def run_floor_group() -> None:
        floor_rt = recording_runtime(pgh, lambda *_: boom_group())
        floor_rt.authenticated_clock()
        pgh.cas(floor_rt, GENESIS, Floor(1, pgh.head_digest, "v:1"))

    for label, runner in (
        ("post_lock_check", lambda: swap(pgh, pgh.runtime(), post_lock_check=boom_group)),
        ("recheck_freshness_and_authority", lambda: swap(pgh, pgh.runtime(), recheck_freshness_and_authority=boom_group)),
        ("recorder_stage5", lambda: swap(pgh, recording_runtime(pgh, lambda *_: boom_group()))),
        ("recorder_floor", run_floor_group),
    ):
        raised_grp = raised_while_handling(OUTER, BaseExceptionGroup, runner)
        member = raised_grp.exceptions[0]
        assert raised_grp.__cause__ is None and raised_grp.__context__ is None
        assert getattr(raised_grp, "__notes__", None) is None
        assert member.__cause__ is None and member.__context__ is None
        assert getattr(member, "__notes__", None) is None
        assert SECRET not in rendered(raised_grp) and OUTER not in rendered(raised_grp), label
        assert state(pgh) == (GENESIS, (None, 0))
