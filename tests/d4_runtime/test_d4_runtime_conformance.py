"""One conformance suite, three backends.

`local`    LocalFileProtectedRuntime (existing, non-production reference behaviour)
`pg-fake`  PostgresProtectedRuntime over the in-memory SQL model (always runs)
`pg-real`  PostgresProtectedRuntime over a disposable PostgreSQL 16+ (opt-in:
           SMART_ADS_TEST_POSTGRES_DSN + psycopg; skipped otherwise)
Every case must behave the same on all of them.
"""
from __future__ import annotations

import threading
from pathlib import Path

import pytest

from tests.d4_runtime._harness import NOW, Harness, build_harness, build_manifest, constant_clock
from tests.governance._decomposition_b2_fixtures import make_sequence_clock_provider
from tools.governance.decomposition_runtime import HEAD, AdmissionVerifier, ClockInterval, Floor
from tools.governance.locator import make_locator

OTHER_DIGEST = "sha256:" + "1" * 64


@pytest.fixture(params=["local", "pg-fake", "pg-real"])
def harness(request: pytest.FixtureRequest, tmp_path: Path) -> Harness:
    pg = request.getfixturevalue("pg") if request.param == "pg-real" else None
    return build_harness(request.param, tmp_path, pg)


def _at(second: int) -> ClockInterval:
    stamp = f"2026-09-07T10:00:{second:02d}Z"
    return ClockInterval(stamp, stamp)


def test_initial_reads_return_pinned_configuration_head_and_floor(harness: Harness) -> None:
    rt, pins = harness.runtime(), harness.pins
    assert rt.configuration_bytes() == harness.config_bytes
    assert rt.installation_authority() == pins.installation_authority
    assert rt.read_head(pins.head_register) == harness.head_locator
    locator, floor = rt.read_checkpoint(pins.checkpoint_register)
    assert locator == harness.checkpoint_locator
    assert floor == Floor(0, None, "v:1")


def test_cas_advances_floor_and_bumps_the_opaque_version(harness: Harness) -> None:
    rt, head = harness.runtime(), harness.head_digest
    assert harness.cas(rt, Floor(0, None, "v:1"), Floor(1, head, "v:1")) is True
    assert harness.floor() == Floor(1, head, "v:2")
    assert harness.cas(rt, Floor(1, head, "v:2"), Floor(1, head, "v:2")) is True
    assert harness.floor() == Floor(1, head, "v:3")


def test_correct_floor_with_stale_head_returns_false_and_writes_nothing(harness: Harness) -> None:
    stale = make_locator(HEAD, b"some-other-head")
    rt = harness.runtime()
    assert harness.cas(rt, Floor(0, None, "v:1"), Floor(1, harness.head_digest, "v:1"), head=stale) is False
    assert harness.floor() == Floor(0, None, "v:1")


@pytest.mark.parametrize("stale_floor", [Floor(0, None, "v:0"), Floor(0, None, "v:2"), Floor(0, None, "x")])
def test_stale_floor_version_returns_false_and_writes_nothing(harness: Harness, stale_floor: Floor) -> None:
    rt = harness.runtime()
    assert harness.cas(rt, stale_floor, Floor(1, harness.head_digest, "v:1")) is False
    assert harness.floor() == Floor(0, None, "v:1")


def test_full_old_floor_must_match_not_only_the_version(harness: Harness) -> None:
    rt, head = harness.runtime(), harness.head_digest
    assert harness.cas(rt, Floor(0, None, "v:1"), Floor(1, head, "v:1")) is True
    for wrong in (Floor(1, OTHER_DIGEST, "v:2"), Floor(0, None, "v:2"), Floor(1, head, "v:1")):
        assert harness.cas(rt, wrong, Floor(1, head, "v:2")) is False
    assert harness.floor() == Floor(1, head, "v:2")


def test_floor_is_monotonic_and_same_epoch_forks_are_rejected(harness: Harness) -> None:
    rt, head = harness.runtime(), harness.head_digest
    assert harness.cas(rt, Floor(0, None, "v:1"), Floor(1, head, "v:1")) is True
    current = Floor(1, head, "v:2")
    with pytest.raises(ValueError, match="rollback"):
        harness.cas(rt, current, Floor(0, None, "v:2"))
    with pytest.raises(ValueError, match="fork"):
        harness.cas(rt, current, Floor(1, OTHER_DIGEST, "v:2"))
    assert harness.floor() == current


def test_new_floor_must_match_the_authoritative_head(harness: Harness) -> None:
    rt = harness.runtime()
    with pytest.raises(ValueError, match="head_digest must match"):
        harness.cas(rt, Floor(0, None, "v:1"), Floor(1, OTHER_DIGEST, "v:1"))
    with pytest.raises(ValueError, match="epoch must match"):
        harness.cas(rt, Floor(0, None, "v:1"), Floor(2, harness.head_digest, "v:1"))
    assert harness.floor() == Floor(0, None, "v:1")


def test_wrong_register_names_are_rejected(harness: Harness) -> None:
    rt, pins = harness.runtime(), harness.pins
    with pytest.raises(ValueError):
        rt.read_head(pins.checkpoint_register)
    with pytest.raises(ValueError):
        rt.read_checkpoint(pins.head_register)
    with pytest.raises(ValueError):
        rt.compare_and_swap(
            "checkpoint:other", Floor(0, None, "v:1"), Floor(1, harness.head_digest, "v:1"),
            pins.head_register, harness.head_locator,
        )


def test_head_floor_and_clock_are_observed_in_one_coherent_read(harness: Harness) -> None:
    snap = harness.runtime().observe_coherent_state_and_clock()
    assert set(snap) == {
        "clock", "key_state_head_locator", "floor", "decomposition_head_locator",
        "decomposition_floor_epoch",
    }
    assert snap["clock"] == NOW and snap["floor"] == Floor(0, None, "v:1")
    assert snap["key_state_head_locator"] == harness.head_locator
    assert snap["decomposition_head_locator"] is None and snap["decomposition_floor_epoch"] == 0
    head, clock = harness.runtime().observe_head_and_clock(harness.pins.head_register)
    assert head == harness.head_locator and clock == NOW


def test_clock_reversal_inside_a_process_is_rejected(harness: Harness) -> None:
    rt = harness.runtime(make_sequence_clock_provider([_at(5), _at(3)]))
    assert rt.authenticated_clock() == _at(5)
    with pytest.raises(ValueError, match="moved backwards"):
        rt.authenticated_clock()


def test_clock_before_the_persisted_watermark_is_rejected(harness: Harness) -> None:
    with pytest.raises(ValueError, match="persisted"):
        harness.runtime(constant_clock(_at(0))).authenticated_clock()


def test_malformed_clock_interval_is_rejected(harness: Harness) -> None:
    with pytest.raises(ValueError):
        harness.runtime(constant_clock(ClockInterval("2026-09-07T10:00:09Z", "2026-09-07T10:00:03Z"))).authenticated_clock()


def test_floor_and_clock_watermark_survive_a_restart(harness: Harness) -> None:
    head = harness.head_digest
    rt = harness.runtime(constant_clock(_at(9)))
    assert rt.authenticated_clock() == _at(9)
    assert harness.cas(rt, Floor(0, None, "v:1"), Floor(1, head, "v:1")) is True
    restarted = harness.runtime(constant_clock(_at(9)))
    assert restarted.read_checkpoint(harness.pins.checkpoint_register)[1] == Floor(1, head, "v:2")
    assert restarted.authenticated_clock() == _at(9)
    with pytest.raises(ValueError, match="persisted"):
        harness.runtime(constant_clock(_at(5))).authenticated_clock()


def test_concurrent_cas_from_independent_runtimes_succeeds_exactly_once(harness: Harness) -> None:
    workers = 6
    runtimes = [harness.runtime() for _ in range(workers)]
    barrier = threading.Barrier(workers)
    outcomes: list[bool] = []
    failures: list[BaseException] = []

    def work(rt) -> None:
        try:
            floor = rt.read_checkpoint(harness.pins.checkpoint_register)[1]
            barrier.wait(timeout=30)
            outcomes.append(harness.cas(rt, floor, Floor(1, harness.head_digest, floor.version)))
        except BaseException as exc:  # noqa: BLE001 - surfaced by the assertion below
            failures.append(exc)

    threads = [threading.Thread(target=work, args=(rt,)) for rt in runtimes]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not failures, failures
    assert sorted(outcomes) == [False] * (workers - 1) + [True]
    assert harness.floor() == Floor(1, harness.head_digest, "v:2")


def test_admission_verifier_runs_end_to_end_and_authorizes_no_effect(harness: Harness) -> None:
    source, manifest = build_manifest(harness.world)
    verifier = AdmissionVerifier(harness.runtime(), harness.pins, harness.world["store"], harness.world["adr_bytes"])
    result = verifier.verify(source, harness.world["inventory"][1], manifest)
    assert result["verification_status"] == "VERIFIED" and result["effect_authorized"] is False
    assert result["floor_before"]["epoch"] == 0 and result["floor_after"]["epoch"] == 1
    assert harness.floor() == Floor(1, harness.head_digest, "v:2")
    again = AdmissionVerifier(harness.runtime(), harness.pins, harness.world["store"], harness.world["adr_bytes"])
    assert again.verify(source, harness.world["inventory"][1], manifest)["verification_status"] == "VERIFIED"
    assert harness.floor() == Floor(1, harness.head_digest, "v:3")


def test_admission_verifier_rejects_a_stale_final_clock(harness: Harness) -> None:
    source, manifest = build_manifest(harness.world)
    expired = ClockInterval("2026-09-07T10:06:00Z", "2026-09-07T10:06:00Z")
    rt = harness.runtime(make_sequence_clock_provider([NOW, expired]))
    verifier = AdmissionVerifier(rt, harness.pins, harness.world["store"], harness.world["adr_bytes"])
    with pytest.raises(ValueError, match="stale"):
        verifier.verify(source, harness.world["inventory"][1], manifest)


def test_admission_verifier_rejects_an_overly_uncertain_clock_before_any_cas(harness: Harness) -> None:
    source, manifest = build_manifest(harness.world)
    wide = ClockInterval("2026-09-07T10:00:01Z", "2026-09-07T10:06:00Z")
    verifier = AdmissionVerifier(
        harness.runtime(constant_clock(wide)), harness.pins, harness.world["store"], harness.world["adr_bytes"]
    )
    with pytest.raises(ValueError):
        verifier.verify(source, harness.world["inventory"][1], manifest)
    assert harness.floor() == Floor(0, None, "v:1")
