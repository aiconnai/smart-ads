"""Durable one-way reservation ledger: CAS, schema guards, tamper detection, recovery, races."""
from __future__ import annotations

import multiprocessing
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError

from tests.provider_runtime import _workers
from tests.provider_runtime._support import ProviderBackendSpec, exec_raw, is_db_integrity_error, open_ledger
from tests.provider_runtime._world import HEAD0, build_world, make_authorization, make_clock, ts6, T_EXEC, T_RES
from tools.provider_runtime.backends import LedgerDialect
from tools.provider_runtime.ports import (
    FinalizationError,
    LedgerIntegrityError,
    LedgerTransitionError,
    RecoveryBlockedError,
    ReservationConflictError,
)
from tools.provider_runtime.reservation_ledger import (
    _SCHEMA,
    PHASE_CLAIMED,
    PHASE_DISPATCH_STARTED,
    PHASE_RESERVED,
    PHASE_RESPONSE_RECEIVED,
    ReservationLedger,
)
from tools.provider_runtime.reservation_service import _build_record

PRE = "pre_dispatch_freshness_failure"
AMB = "ambiguous_external_effect"


def _reserved(spec_or_path: ProviderBackendSpec | Path):
    world = build_world(spec_or_path)
    locator = world.reserve()
    return world, locator, world.ledger.get(locator)


def _assert_exec_integrity_error(spec: ProviderBackendSpec, sql: str, params: tuple[object, ...] = ()) -> None:
    with pytest.raises(Exception) as exc_info:
        exec_raw(spec, sql, params)
    assert is_db_integrity_error(exc_info.value), exc_info.value


def test_reserve_persists_a_verified_row_that_survives_reopen(backend_spec: ProviderBackendSpec) -> None:
    world, locator, row = _reserved(backend_spec)
    assert (row.state, row.phase, row.in_doubt_reason) == ("reserved", PHASE_RESERVED, None)
    assert row.reservation_locator == locator
    assert (row.facts.authority_epoch, row.facts.authority_digest) == (HEAD0.epoch, HEAD0.digest)
    reopened = open_ledger(backend_spec)
    again = reopened.get(locator)
    assert again is not None and again.record == row.record and again.authorization == row.authorization
    assert reopened.get_by_key(row.key) == again


def test_pair_reuse_and_nonce_reuse_are_rejected_at_the_ledger(backend_spec: ProviderBackendSpec) -> None:
    world, _, row = _reserved(backend_spec)
    with pytest.raises(ReservationConflictError):
        world.ledger.reserve(record=row.record, authorization=row.authorization, facts=row.facts)
    other = replace(row.authorization, parameters_digest="sha256:" + "d" * 64)
    assert other.locator().content_digest != row.key.authorization_digest
    record = _build_record(other, make_clock(T_RES))
    with pytest.raises(ReservationConflictError):  # same nonce, different authorization digest
        world.ledger.reserve(record=record, authorization=other, facts=row.facts)
    fresh = make_authorization(world.bundle, "operational", nonce="nonce-0002")
    world.ledger.reserve(record=_build_record(fresh, make_clock(T_RES)), authorization=fresh, facts=row.facts)


def test_reserve_rejects_a_record_that_does_not_bind_its_authorization(backend_spec: ProviderBackendSpec) -> None:
    world, _, row = _reserved(backend_spec)
    fresh = make_authorization(world.bundle, "operational", nonce="nonce-0003")
    foreign = _build_record(row.authorization, make_clock(T_RES))
    with pytest.raises(ClosedValidationError):
        world.ledger.reserve(record=foreign, authorization=fresh, facts=row.facts)


def test_phase_machine_only_moves_forward_and_terminal_rows_are_frozen(backend_spec: ProviderBackendSpec) -> None:
    world, locator, row = _reserved(backend_spec)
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
        lambda: ledger.mark_response_received(
            key, response_digest="sha256:" + "0" * 64, dispatch_now_us=T_RES, dispatch_lower_us=T_RES - 500_000,
        ),
        lambda: ledger.mark_in_doubt(key, reason=AMB, failure_code="again", phases=(0, 1, 2, 3)),
        lambda: ledger.finalize_consumed(key, execution_json=b"{}", consumption_json=b"{}"),
    ):
        with pytest.raises(LedgerTransitionError):
            action()
    for sql in (
        "UPDATE reservation SET phase = 3",
        "UPDATE reservation SET state = 'reserved', in_doubt_reason = NULL",
        "DELETE FROM reservation",
    ):
        _assert_exec_integrity_error(backend_spec, sql)


def test_schema_blocks_identity_rewrites_and_phase_regression(backend_spec: ProviderBackendSpec) -> None:
    world, _, row = _reserved(backend_spec)
    world.ledger.claim(row.key)
    cases = (
        ("UPDATE reservation SET phase = 0", ()),
        ("UPDATE reservation SET nonce = ?", ("nonce-evil",)),
        ("UPDATE reservation SET reservation_json = ?", (b"{}",)),
        ("UPDATE reservation SET authority_digest = ?", ("sha256:" + "00" * 32,)),
    )
    for sql, params in cases:
        _assert_exec_integrity_error(backend_spec, sql, params)


def test_consumed_requires_phase_three_and_an_appended_consumption_row(backend_spec: ProviderBackendSpec) -> None:
    world, locator, row = _reserved(backend_spec)
    ledger, key = world.ledger, row.key
    ledger.claim(key)
    ledger.mark_dispatch_started(key)
    with pytest.raises(LedgerTransitionError):  # phase 2 cannot be consumed; txn rolls back the append
        ledger.finalize_consumed(key, execution_json=b'{"e":1}', consumption_json=b'{"c":1}')
    assert ledger.get_consumption(key) is None
    ledger.mark_response_received(
        key, response_digest="sha256:" + "1" * 64, dispatch_now_us=T_RES, dispatch_lower_us=T_RES - 500_000,
    )
    _assert_exec_integrity_error(backend_spec, "UPDATE reservation SET state = 'consumed'")  # no consumption row yet
    with pytest.raises(LedgerTransitionError, match="invalid_consumption_chain"):
        ledger.finalize_consumed(key, execution_json=b'{"e":1}', consumption_json=b'{"c":1}')
    assert ledger.get_consumption(key) is None
    result = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "2" * 64)
    world.executor.finalize_consumption(reservation_locator=locator, result_locator=result)
    final = ledger.get(locator)
    stored = ledger.get_consumption(key)
    assert final.state == "consumed" and stored is not None and stored.execution_json
    with pytest.raises(LedgerTransitionError):
        ledger.finalize_consumed(key, execution_json=b"{}", consumption_json=b"{}")
    for sql, params in (
        ("DELETE FROM consumption", ()),
        ("UPDATE consumption SET execution_json = ?", (b"\x00",)),
    ):
        _assert_exec_integrity_error(backend_spec, sql, params)


def test_tampered_row_bytes_fail_closed_on_read(backend_spec: ProviderBackendSpec) -> None:
    world, locator, _ = _reserved(backend_spec)
    if backend_spec.kind == "sqlite":
        exec_raw(backend_spec, "DROP TRIGGER reservation_guard")
    else:
        exec_raw(backend_spec, "ALTER TABLE reservation DISABLE TRIGGER reservation_guard")
    exec_raw(backend_spec, "UPDATE reservation SET reservation_json = ?", (b"{}",))
    with pytest.raises(LedgerIntegrityError):
        world.ledger.get(locator)


def test_dispatch_sample_survives_reopen_and_cannot_be_changed(backend_spec: ProviderBackendSpec) -> None:
    world, loc, row = _reserved(backend_spec)
    world.executor.fetch_observations(world.call_for(loc))
    restarted = build_world(backend_spec, clocks=(make_clock(T_EXEC - 1),))
    stored = restarted.ledger.get(loc)
    assert (stored.dispatch_now_us, stored.dispatch_lower_us) == (T_EXEC, T_EXEC - 500_000)
    for column in ("dispatch_now_us", "dispatch_lower_us"):
        with pytest.raises(Exception) as exc_info:
            exec_raw(backend_spec, f"UPDATE reservation SET {column} = NULL")
        assert is_db_integrity_error(exc_info.value) and "dispatch_clock_immutable" in str(exc_info.value)
    result = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "2" * 64)
    with pytest.raises(FinalizationError, match="clock_now_regressed"):
        restarted.executor.finalize_consumption(reservation_locator=loc, result_locator=result)
    assert restarted.ledger.get(loc).state == "in_doubt"
    assert restarted.ledger.get_consumption(row.key) is None


def test_ledger_rejects_backdated_execution_even_for_an_otherwise_valid_chain(
    backend_spec: ProviderBackendSpec,
) -> None:
    world, loc, row = _reserved(backend_spec)
    world.executor.fetch_observations(world.call_for(loc))
    result = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "2" * 64)
    execution, consumption = world.executor._build_records(row, result, ts6(T_EXEC - 1))
    with pytest.raises(LedgerTransitionError, match="invalid_consumption_chain"):
        world.ledger.finalize_consumed(row.key, execution_json=execution[2], consumption_json=consumption[2])
    assert world.ledger.get_consumption(row.key) is None


def test_dispatch_committed_just_before_finalize_is_checked_in_the_write_transaction(
    backend_spec: ProviderBackendSpec, monkeypatch: pytest.MonkeyPatch,
) -> None:
    world, _, row = _reserved(backend_spec)
    ledger = world.ledger
    ledger.claim(row.key)
    ledger.mark_dispatch_started(row.key)
    writer = open_ledger(backend_spec)
    original = ledger._txn

    @contextmanager
    def interleave(name):
        if name == "finalize":
            writer.mark_response_received(
                row.key, response_digest="sha256:" + "1" * 64,
                dispatch_now_us=T_EXEC, dispatch_lower_us=T_EXEC - 500_000,
            )
        with original(name) as cx:
            yield cx

    monkeypatch.setattr(ledger, "_txn", interleave)
    result = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "2" * 64)
    execution, consumption = world.executor._build_records(row, result, ts6(T_EXEC - 1))
    with pytest.raises(LedgerTransitionError, match="invalid_consumption_chain"):
        ledger.finalize_consumed(row.key, execution_json=execution[2], consumption_json=consumption[2])
    stored = writer.get_by_key(row.key)
    assert (stored.state, stored.phase, stored.dispatch_now_us) == ("reserved", PHASE_RESPONSE_RECEIVED, T_EXEC)
    assert writer.get_consumption(row.key) is None


def _legacy_copy(tmp_path: Path) -> Path:
    legacy = tmp_path / "legacy.db"
    cx = sqlite3.connect(legacy)
    try:
        cx.executescript(_SCHEMA)
        cx.execute("PRAGMA user_version=20260101")
        cx.execute("ATTACH DATABASE ? AS sample", (str(tmp_path / "ledger.db"),))
        columns = ", ".join(r[1] for r in cx.execute("PRAGMA main.table_info(reservation)"))
        cx.execute(f"INSERT INTO main.reservation SELECT {columns} FROM sample.reservation")
        cx.execute("INSERT INTO main.consumption SELECT * FROM sample.consumption")
        cx.commit()
    finally:
        cx.close()
    return legacy


def test_concurrent_legacy_upgrade_preserves_terminal_consumption(tmp_path: Path) -> None:
    world, loc, row = _reserved(tmp_path / "ledger.db")
    world.executor.fetch_observations(world.call_for(loc))
    result = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "2" * 64)
    world.executor.finalize_consumption(reservation_locator=loc, result_locator=result)
    before = world.ledger.get_consumption(row.key)
    assert before is not None
    legacy = _legacy_copy(tmp_path)

    def reopen(_):
        ledger = ReservationLedger(legacy)
        stored = ledger.get(loc)
        assert (stored.state, stored.dispatch_now_us, stored.dispatch_lower_us) == ("consumed", None, None)
        return ledger.get_consumption(row.key)

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(reopen, range(8))) == [before] * 8


def test_legacy_response_without_dispatch_clock_cannot_be_consumed(tmp_path: Path) -> None:
    world, loc, row = _reserved(tmp_path / "ledger.db")
    world.executor.fetch_observations(world.call_for(loc))
    legacy = _legacy_copy(tmp_path)
    restarted = build_world(legacy)
    assert restarted.ledger.get(loc).record == row.record
    result = ArtifactLocator.from_digest("smart_ads/collection_result/v1", "sha256:" + "2" * 64)
    with pytest.raises(FinalizationError, match="dispatch_clock_missing"):
        restarted.executor.finalize_consumption(reservation_locator=loc, result_locator=result)
    assert ReservationLedger(legacy).get(loc).state == "in_doubt"
    assert restarted.ledger.get_consumption(row.key) is None


def test_tampered_schema_fails_closed_when_the_ledger_is_opened(tmp_path: Path) -> None:
    world, _, _ = _reserved(tmp_path / "tamper.db")
    cx = sqlite3.connect(tmp_path / "tamper.db")
    cx.execute("DROP TRIGGER reservation_guard")
    cx.execute("CREATE TRIGGER reservation_guard BEFORE UPDATE ON reservation BEGIN SELECT 1; END")
    cx.commit()
    cx.close()
    with pytest.raises(LedgerIntegrityError):
        ReservationLedger(tmp_path / "tamper.db")


def test_in_memory_and_uri_paths_are_refused(tmp_path: Path) -> None:
    for bad in (":memory:", "file:ledger?mode=memory", ""):
        with pytest.raises(ClosedValidationError):
            ReservationLedger(bad)


def test_recover_needs_the_exclusive_lock_and_orphans_become_in_doubt(backend_spec: ProviderBackendSpec) -> None:
    world, _, row = _reserved(backend_spec)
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


def test_recover_leaves_unclaimed_rows_unless_asked(backend_spec: ProviderBackendSpec) -> None:
    world, _, row = _reserved(backend_spec)
    assert world.ledger.recover() == ()
    assert world.ledger.get_by_key(row.key).state == "reserved"
    assert world.ledger.recover(include_unclaimed=True) == (row.key,)
    assert world.ledger.get_by_key(row.key).state == "in_doubt"


def test_phase_three_rows_are_recovered_too(backend_spec: ProviderBackendSpec) -> None:
    world, _, row = _reserved(backend_spec)
    for step in (world.ledger.claim, world.ledger.mark_dispatch_started):
        step(row.key)
    world.ledger.mark_response_received(
        row.key, response_digest="sha256:" + "2" * 64, dispatch_now_us=T_RES, dispatch_lower_us=T_RES - 500_000,
    )
    assert world.ledger.get_by_key(row.key).phase == PHASE_RESPONSE_RECEIVED
    assert world.ledger.recover() == (row.key,)


def _spawn_one(ctx, queue, *, spec: ProviderBackendSpec, log: str, mode: str, call_json: str | None = None) -> Any:
    proc = ctx.Process(target=_workers.worker, args=(spec, log, mode, call_json, None, queue))
    proc.start()
    return proc


def test_concurrent_processes_reserving_the_same_pair_yield_exactly_one_winner(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    ctx = multiprocessing.get_context("spawn")
    queue = ctx.Queue()
    log = str(tmp_path / "race.log")
    procs: list[Any] = []
    try:
        for _ in range(6):
            procs.append(_spawn_one(ctx, queue, spec=backend_spec, log=log, mode="reserve"))
        results = [queue.get(timeout=180) for _ in procs]
        for proc in procs:
            proc.join(timeout=60)
            assert proc.exitcode == 0
    finally:
        for proc in procs:
            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=5)
                if proc.is_alive():
                    proc.kill()
                    proc.join(timeout=5)
            if not proc.is_alive():
                proc.close()
        queue.close()
        queue.join_thread()
    winners = [r for r in results if r[0] == "reserved"]
    losers = [r for r in results if r[0] == "ReservationRefusedError"]
    assert len(winners) == 1 and len(losers) == len(procs) - 1
    assert {reason for _, reason in losers} == {"reservation_conflict"}
    count = exec_raw(backend_spec, "SELECT COUNT(*) FROM reservation")[0][0]
    assert count == 1


@pytest.mark.parametrize("assignment", [
    "phase=3", "authority_epoch=authority_epoch+1", "clock_lower_us=clock_lower_us+1", "clock_now_us=clock_now_us+1",
])
def test_guard_prevents_skipping_claim_or_changing_pins(
    backend_spec: ProviderBackendSpec, assignment: str,
) -> None:
    world, _, _ = _reserved(backend_spec)
    _assert_exec_integrity_error(backend_spec, f"UPDATE reservation SET {assignment}")


def test_non_unique_reserve_constraint_is_redacted_and_empty_phases_rejected(
    backend_spec: ProviderBackendSpec,
) -> None:
    world, _, row = _reserved(backend_spec)
    bad_auth = make_authorization(world.bundle, world.call_side, nonce="nonce-bad-facts")
    bad_rec = _build_record(bad_auth, make_clock(T_RES))
    bad_facts = replace(row.facts, authority_digest=None)  # type: ignore[arg-type]
    with pytest.raises(ClosedValidationError) as exc_info:
        world.ledger.reserve(record=bad_rec, authorization=bad_auth, facts=bad_facts)
    assert not isinstance(exc_info.value, ReservationConflictError)
    with pytest.raises(LedgerTransitionError, match="empty phases"):
        world.ledger.mark_in_doubt(row.key, reason=AMB, failure_code="empty_test", phases=())


def test_invalid_or_forged_dialect_raises_closed_validation_error(tmp_path: Path) -> None:
    forged_sqlite = LedgerDialect("sqlite", "?", "BEGIN", "BEGIN", "")
    for bad in ("sqlite", forged_sqlite):
        with pytest.raises(ClosedValidationError):
            ReservationLedger(tmp_path / "d.sqlite3", dialect=bad)  # type: ignore[arg-type]
    forged_pg = LedgerDialect("postgresql", "%s", "BEGIN", "BEGIN", "")
    for bad in ("postgresql", forged_pg):
        with pytest.raises(ClosedValidationError):
            ReservationLedger.from_connection_factory(lambda: None, dialect=bad)  # type: ignore[arg-type]
