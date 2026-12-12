"""Durable one-way reservation ledger: CAS, schema guards, tamper detection, recovery, races."""
from __future__ import annotations

import multiprocessing
import sqlite3
from dataclasses import replace
from pathlib import Path

import pytest

from smart_ads.contracts.scalars import ClosedValidationError

from tests.provider_runtime._world import HEAD0, build_world, make_authorization, make_clock, T_RES
from tests.provider_runtime import _workers
from tools.provider_runtime.ports import (
    LedgerIntegrityError,
    LedgerTransitionError,
    RecoveryBlockedError,
    ReservationConflictError,
)
from tools.provider_runtime.reservation_ledger import (
    PHASE_CLAIMED,
    PHASE_DISPATCH_STARTED,
    PHASE_RESERVED,
    PHASE_RESPONSE_RECEIVED,
    ReservationLedger,
)
from tools.provider_runtime.reservation_service import _build_record

PRE = "pre_dispatch_freshness_failure"
AMB = "ambiguous_external_effect"


def _reserved(tmp_path: Path):
    world = build_world(tmp_path / "ledger.db")
    locator = world.reserve()
    return world, locator, world.ledger.get(locator)


def _raw(world) -> sqlite3.Connection:
    return sqlite3.connect(world.ledger._path)  # noqa: SLF001 - test-only tamper access


def test_reserve_persists_a_verified_row_that_survives_reopen(tmp_path: Path) -> None:
    world, locator, row = _reserved(tmp_path)
    assert (row.state, row.phase, row.in_doubt_reason) == ("reserved", PHASE_RESERVED, None)
    assert row.reservation_locator == locator
    assert (row.facts.authority_epoch, row.facts.authority_digest) == (HEAD0.epoch, HEAD0.digest)
    reopened = ReservationLedger(tmp_path / "ledger.db")
    again = reopened.get(locator)
    assert again is not None and again.record == row.record and again.authorization == row.authorization
    assert reopened.get_by_key(row.key) == again


def test_pair_reuse_and_nonce_reuse_are_rejected_at_the_ledger(tmp_path: Path) -> None:
    world, _, row = _reserved(tmp_path)
    with pytest.raises(ReservationConflictError):
        world.ledger.reserve(record=row.record, authorization=row.authorization, facts=row.facts)
    other = replace(row.authorization, parameters_digest="sha256:" + "d" * 64)
    assert other.locator().content_digest != row.key.authorization_digest
    record = _build_record(other, make_clock(T_RES))
    with pytest.raises(ReservationConflictError):  # same nonce, different authorization digest
        world.ledger.reserve(record=record, authorization=other, facts=row.facts)
    fresh = make_authorization(world.bundle, "operational", nonce="nonce-0002")
    world.ledger.reserve(record=_build_record(fresh, make_clock(T_RES)), authorization=fresh, facts=row.facts)


def test_reserve_rejects_a_record_that_does_not_bind_its_authorization(tmp_path: Path) -> None:
    world, _, row = _reserved(tmp_path)
    fresh = make_authorization(world.bundle, "operational", nonce="nonce-0003")
    foreign = _build_record(row.authorization, make_clock(T_RES))
    with pytest.raises(ClosedValidationError):
        world.ledger.reserve(record=foreign, authorization=fresh, facts=row.facts)


def test_phase_machine_only_moves_forward_and_terminal_rows_are_frozen(tmp_path: Path) -> None:
    world, locator, row = _reserved(tmp_path)
    ledger, key = world.ledger, row.key
    with pytest.raises(LedgerTransitionError):
        ledger.mark_dispatch_started(key)  # cannot skip the claim
    ledger.claim(key)
    with pytest.raises(LedgerTransitionError):
        ledger.claim(key)  # exactly one claimant
    with pytest.raises(LedgerTransitionError):
        ledger.mark_in_doubt(key, reason=AMB, failure_code="x", phases=(PHASE_DISPATCH_STARTED,))
    ledger.mark_dispatch_started(key)
    with pytest.raises(LedgerTransitionError):
        ledger.mark_in_doubt(key, reason=PRE, failure_code="x", phases=(PHASE_CLAIMED,))
    ledger.mark_in_doubt(key, reason=AMB, failure_code="boom", phases=(PHASE_DISPATCH_STARTED,))
    frozen = ledger.get(locator)
    assert (frozen.state, frozen.phase, frozen.in_doubt_reason, frozen.failure_code) == ("in_doubt", 2, AMB, "boom")
    for action in (
        lambda: ledger.claim(key),
        lambda: ledger.mark_dispatch_started(key),
        lambda: ledger.mark_response_received(key, response_digest="sha256:" + "0" * 64),
        lambda: ledger.mark_in_doubt(key, reason=AMB, failure_code="again", phases=(0, 1, 2, 3)),
        lambda: ledger.finalize_consumed(key, execution_json=b"{}", consumption_json=b"{}"),
    ):
        with pytest.raises(LedgerTransitionError):
            action()
    cx = _raw(world)
    for sql in (
        "UPDATE reservation SET phase = 3",
        "UPDATE reservation SET state = 'reserved', in_doubt_reason = NULL",
        "DELETE FROM reservation",
    ):
        with pytest.raises(sqlite3.IntegrityError):
            cx.execute(sql)
    cx.close()


def test_schema_blocks_identity_rewrites_and_phase_regression(tmp_path: Path) -> None:
    world, _, row = _reserved(tmp_path)
    world.ledger.claim(row.key)
    cx = _raw(world)
    for sql in (
        "UPDATE reservation SET phase = 0",
        "UPDATE reservation SET nonce = 'nonce-evil'",
        "UPDATE reservation SET reservation_json = x'7b7d'",
        "UPDATE reservation SET authority_digest = 'sha256:' || hex(zeroblob(32))",
    ):
        with pytest.raises(sqlite3.IntegrityError):
            cx.execute(sql)
    cx.close()


def test_consumed_requires_phase_three_and_an_appended_consumption_row(tmp_path: Path) -> None:
    world, locator, row = _reserved(tmp_path)
    ledger, key = world.ledger, row.key
    ledger.claim(key)
    ledger.mark_dispatch_started(key)
    with pytest.raises(LedgerTransitionError):  # phase 2 cannot be consumed; txn rolls back the append
        ledger.finalize_consumed(key, execution_json=b'{"e":1}', consumption_json=b'{"c":1}')
    assert ledger.get_consumption(key) is None
    ledger.mark_response_received(key, response_digest="sha256:" + "1" * 64)
    cx = _raw(world)
    with pytest.raises(sqlite3.IntegrityError):  # no consumption row yet
        cx.execute("UPDATE reservation SET state = 'consumed'")
    cx.close()
    with pytest.raises(LedgerTransitionError, match="invalid_consumption_chain"):
        ledger.finalize_consumed(key, execution_json=b'{"e":1}', consumption_json=b'{"c":1}')
    assert ledger.get_consumption(key) is None
    from smart_ads.contracts.jcs import ArtifactLocator
    result = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "2" * 64)
    world.executor.finalize_consumption(reservation_locator=locator, result_locator=result)
    final = ledger.get(locator)
    stored = ledger.get_consumption(key)
    assert final.state == "consumed" and stored is not None and stored.execution_json
    with pytest.raises(LedgerTransitionError):
        ledger.finalize_consumed(key, execution_json=b"{}", consumption_json=b"{}")
    cx = _raw(world)
    for sql in ("DELETE FROM consumption", "UPDATE consumption SET execution_json = x'00'"):
        with pytest.raises(sqlite3.IntegrityError):
            cx.execute(sql)
    cx.close()


def test_tampered_row_bytes_fail_closed_on_read(tmp_path: Path) -> None:
    world, locator, _ = _reserved(tmp_path)
    cx = _raw(world)
    cx.execute("DROP TRIGGER reservation_guard")
    cx.execute("UPDATE reservation SET reservation_json = x'7b7d'")
    cx.commit()
    cx.close()
    with pytest.raises(LedgerIntegrityError):
        world.ledger.get(locator)


def test_tampered_schema_fails_closed_when_the_ledger_is_opened(tmp_path: Path) -> None:
    world, _, _ = _reserved(tmp_path)
    cx = _raw(world)
    cx.execute("DROP TRIGGER reservation_guard")
    cx.execute("CREATE TRIGGER reservation_guard BEFORE UPDATE ON reservation BEGIN SELECT 1; END")
    cx.commit()
    cx.close()
    with pytest.raises(LedgerIntegrityError):
        ReservationLedger(tmp_path / "ledger.db")


def test_in_memory_and_uri_paths_are_refused(tmp_path: Path) -> None:
    for bad in (":memory:", "file:ledger?mode=memory", ""):
        with pytest.raises(ClosedValidationError):
            ReservationLedger(bad)


def test_recover_needs_the_exclusive_lock_and_orphans_become_in_doubt(tmp_path: Path) -> None:
    world, _, row = _reserved(tmp_path)
    ledger = world.ledger
    ledger.claim(row.key)
    with ledger.shared_lease():
        with pytest.raises(RecoveryBlockedError):
            ledger.recover()
    recovered = ledger.recover()
    assert recovered == (row.key,)
    after = ledger.get_by_key(row.key)
    assert (after.state, after.in_doubt_reason, after.failure_code) == ("in_doubt", AMB, "worker_loss_recovered")
    assert ledger.recover() == ()


def test_recover_leaves_unclaimed_rows_unless_asked(tmp_path: Path) -> None:
    world, _, row = _reserved(tmp_path)
    assert world.ledger.recover() == ()
    assert world.ledger.get_by_key(row.key).state == "reserved"
    assert world.ledger.recover(include_unclaimed=True) == (row.key,)
    assert world.ledger.get_by_key(row.key).state == "in_doubt"


def test_phase_three_rows_are_recovered_too(tmp_path: Path) -> None:
    world, _, row = _reserved(tmp_path)
    for step in (world.ledger.claim, world.ledger.mark_dispatch_started):
        step(row.key)
    world.ledger.mark_response_received(row.key, response_digest="sha256:" + "2" * 64)
    assert world.ledger.get_by_key(row.key).phase == PHASE_RESPONSE_RECEIVED
    assert world.ledger.recover() == (row.key,)


def _spawn(ctx, queue, *, db: str, log: str, mode: str, call_json: str | None = None, count: int = 6) -> list:
    procs = [
        ctx.Process(target=_workers.worker, args=(db, log, mode, call_json, None, queue))
        for _ in range(count)
    ]
    for proc in procs:
        proc.start()
    return procs


def test_concurrent_processes_reserving_the_same_pair_yield_exactly_one_winner(tmp_path: Path) -> None:
    ctx = multiprocessing.get_context("spawn")
    queue = ctx.Queue()
    db, log = str(tmp_path / "race.db"), str(tmp_path / "race.log")
    ReservationLedger(db)  # create the schema once so workers only race on the insert
    procs = _spawn(ctx, queue, db=db, log=log, mode="reserve")
    results = [queue.get(timeout=180) for _ in procs]
    for proc in procs:
        proc.join(timeout=60)
        assert proc.exitcode == 0
    winners = [r for r in results if r[0] == "reserved"]
    losers = [r for r in results if r[0] == "ReservationRefusedError"]
    assert len(winners) == 1 and len(losers) == len(procs) - 1
    assert {reason for _, reason in losers} == {"reservation_conflict"}
    count = sqlite3.connect(db).execute("SELECT COUNT(*) FROM reservation").fetchone()[0]
    assert count == 1

@pytest.mark.parametrize("assignment", [
    "phase=3", "authority_epoch=authority_epoch+1", "clock_lower_us=clock_lower_us+1", "clock_now_us=clock_now_us+1",
])
def test_guard_prevents_skipping_claim_or_changing_pins(tmp_path: Path, assignment: str) -> None:
    world, _, _ = _reserved(tmp_path)
    cx = _raw(world)
    try:
        with pytest.raises(sqlite3.IntegrityError):
            cx.execute(f"UPDATE reservation SET {assignment}")
    finally:
        cx.close()
