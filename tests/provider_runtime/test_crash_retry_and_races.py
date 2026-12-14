"""Real-process crash, retry and race tests (spawn + ``os._exit`` at injected fault points).

Every child rebuilds its world from scratch against one on-disk ledger; the fake transport appends
durable lines to a log so dispatch/build/credential counts survive the kill and span processes.
No network, wall clock, environment variable or real credential is involved.
"""
from __future__ import annotations

import json
import multiprocessing
import queue as queue_module
from pathlib import Path
from typing import Any

import pytest

from tests.provider_runtime import _workers
from tests.provider_runtime._fakes import count_lines
from tests.provider_runtime._support import ProviderBackendSpec, open_ledger, wait_no_pg_advisory_locks
from tests.provider_runtime._world import build_world
from tools.provider_runtime.executor import execute_live_call
from tools.provider_runtime.ports import (
    ReservationConflictError,
    ReservationRefusedError,
    ReservationUnavailableError,
)
from tools.provider_runtime.reservation_ledger import ReservationKey

CTX = multiprocessing.get_context("spawn")
AMB = "ambiguous_external_effect"
TIMEOUT = 240


def _start(spec: Path | ProviderBackendSpec, log: Path, mode: str, call_json: str | None, point: str | None, results: Any):
    target = spec if isinstance(spec, ProviderBackendSpec) else str(spec)
    proc = CTX.Process(target=_workers.worker, args=(target, str(log), mode, call_json, point, results))
    proc.start()
    return proc


def _cleanup_proc(proc: Any) -> None:
    if proc.is_alive():
        proc.terminate()
        proc.join(timeout=5)
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=5)
    if not proc.is_alive():
        proc.close()


def _run_one(spec: Path | ProviderBackendSpec, log: Path, mode: str, call_json: str | None = None, point: str | None = None):
    results = CTX.Queue()
    proc = _start(spec, log, mode, call_json, point, results)
    try:
        proc.join(timeout=TIMEOUT)
        if proc.is_alive():
            pytest.fail("worker did not finish")
        code = proc.exitcode
        if code == _workers.CRASH_EXIT_CODE:
            return code, None
        try:
            return code, results.get(timeout=5)
        except queue_module.Empty:
            return code, None
    finally:
        _cleanup_proc(proc)
        results.close()
        results.join_thread()


def _run_many(spec: Path | ProviderBackendSpec, log: Path, mode: str, call_json: str | None, count: int) -> list:
    results = CTX.Queue()
    procs: list[Any] = []
    try:
        for _ in range(count):
            procs.append(_start(spec, log, mode, call_json, None, results))
        outcomes = [results.get(timeout=TIMEOUT) for _ in procs]
        for proc in procs:
            proc.join(timeout=60)
            assert proc.exitcode == 0
        return outcomes
    finally:
        for proc in procs:
            _cleanup_proc(proc)
        results.close()
        results.join_thread()


def _reserve(spec: ProviderBackendSpec, tmp_path: Path):
    log = tmp_path / "crash.log"
    world = build_world(spec, log_path=str(log))
    locator = world.reserve()
    return spec, log, locator, world.call_for(locator), world


def _counts(log: Path) -> tuple[int, int, int]:
    path = str(log)
    return (count_lines(path, "credential"), count_lines(path, "build"), count_lines(path, "dispatch"))


def _retry_world(spec: ProviderBackendSpec, log: Path, **kw: Any):
    return build_world(spec, clocks=_workers.exec_clocks(), log_path=str(log), **kw)


# (fault point, row phase left behind, credential/build/dispatch lines already durable)
FETCH_CRASH_POINTS = [
    ("ledger.claim.before_commit", 0, (0, 0, 0)),
    ("executor.after_claim", 1, (0, 0, 0)),
    ("executor.after_credential", 1, (1, 0, 0)),
    ("executor.after_second_check", 2, (1, 0, 0)),
    ("ledger.dispatch_started.before_commit", 1, (1, 0, 0)),
    ("executor.after_dispatch_marked", 2, (1, 0, 0)),
    ("executor.after_transport_built", 2, (1, 1, 0)),
    ("executor.after_provider_response", 2, (1, 1, 1)),
    ("ledger.response_received.before_commit", 2, (1, 1, 1)),
    ("executor.after_response_marked", 3, (1, 1, 1)),
]


@pytest.mark.parametrize(("point", "phase", "counts"), FETCH_CRASH_POINTS, ids=[p[0] for p in FETCH_CRASH_POINTS])
def test_kill_during_fetch_never_redispatches_and_orphans_become_in_doubt(
    backend_spec: ProviderBackendSpec, tmp_path: Path, point: str, phase: int, counts: tuple[int, int, int]
) -> None:
    spec, log, locator, call, _ = _reserve(backend_spec, tmp_path)
    exit_code, result = _run_one(spec, log, "fetch", json.dumps(call.to_dict()), point)
    assert exit_code == _workers.CRASH_EXIT_CODE and result is None
    wait_no_pg_advisory_locks(spec)
    ledger = open_ledger(spec)
    row = ledger.get(locator)
    assert (row.state, row.phase) == ("reserved", phase)
    assert _counts(log) == counts
    retry = _retry_world(spec, log)
    if phase == 0:
        # The claim never became durable: the reservation is intact and runs exactly once.
        retry.executor.fetch_observations(call)
        assert _counts(log) == (1, 1, 1)
        return
    with pytest.raises(ReservationUnavailableError) as claimed:
        retry.executor.fetch_observations(call)
    assert claimed.value.reason_code == "reservation_already_claimed"
    assert ledger.recover() == (row.key,)
    after = ledger.get(locator)
    assert (after.state, after.in_doubt_reason, after.failure_code) == ("in_doubt", AMB, "worker_loss_recovered")
    assert after.phase == phase
    with pytest.raises(ReservationUnavailableError) as terminal:
        retry.executor.fetch_observations(call)
    assert terminal.value.reason_code == "reservation_terminal"
    assert _counts(log) == counts  # the retries added no credential lookup, transport or dispatch
    with pytest.raises(ReservationConflictError):
        ledger.reserve(record=row.record, authorization=row.authorization, facts=row.facts)


def test_retry_after_a_post_dispatch_kill_needs_a_new_authorization_and_nonce(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    spec, log, locator, call, _ = _reserve(backend_spec, tmp_path)
    _run_one(spec, log, "fetch", json.dumps(call.to_dict()), "executor.after_provider_response")
    wait_no_pg_advisory_locks(spec)
    ledger = open_ledger(spec)
    ledger.recover()
    assert _counts(log) == (1, 1, 1)
    again = _retry_world(spec, log)  # same authorization and nonce, brand-new process state
    with pytest.raises(ReservationRefusedError) as same_pair:
        again.service.reserve_admitted_call(admitted_collection_locator=again.bundle.locator, call_side="operational")
    assert same_pair.value.reason_code == "reservation_conflict"
    fresh = build_world(spec, nonce="nonce-0002", log_path=str(log))
    new_loc = fresh.reserve()
    outcome, _ = execute_live_call(
        executor=fresh.executor, bundle=fresh.bundle, call_side="operational",
        reservation_locator=new_loc, inventory_port=fresh.inventory(),
    )
    assert outcome.completeness.status == "complete"
    assert _counts(log) == (2, 2, 2)
    assert ledger.get(locator).state == "in_doubt" and ledger.get(new_loc).state == "consumed"


def test_kill_before_reserve_commit_leaves_nothing_and_an_identical_retry_succeeds(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    log = tmp_path / "r.log"
    exit_code, result = _run_one(backend_spec, log, "reserve", None, "ledger.reserve.before_commit")
    assert exit_code == _workers.CRASH_EXIT_CODE and result is None
    wait_no_pg_advisory_locks(backend_spec)
    world = build_world(backend_spec, log_path=str(log))
    key = ReservationKey(world.authorization.locator().content_digest, world.authorization.single_use_nonce)
    assert world.ledger.get_by_key(key) is None
    assert world.ledger.get(world.reserve()).state == "reserved"


def test_kill_after_reserve_commit_orphans_the_pair_which_cannot_be_reserved_again(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    log = tmp_path / "r.log"
    exit_code, result = _run_one(backend_spec, log, "reserve", None, "ledger.reserve.after_commit")
    assert exit_code == _workers.CRASH_EXIT_CODE and result is None
    wait_no_pg_advisory_locks(backend_spec)
    world = build_world(backend_spec, log_path=str(log))
    key = ReservationKey(world.authorization.locator().content_digest, world.authorization.single_use_nonce)
    assert world.ledger.get_by_key(key).state == "reserved"
    with pytest.raises(ReservationRefusedError) as conflict:
        world.reserve()
    assert conflict.value.reason_code == "reservation_conflict"
    assert world.ledger.recover() == ()  # unclaimed: no I/O was possible
    assert world.ledger.recover(include_unclaimed=True) == (key,)
    assert world.ledger.get_by_key(key).in_doubt_reason == AMB


def test_kill_before_finalize_commit_leaves_a_response_without_consumption_then_in_doubt(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    spec, log, locator, call, _ = _reserve(backend_spec, tmp_path)
    exit_code, _ = _run_one(spec, log, "execute", json.dumps(call.to_dict()), "ledger.finalize.before_commit")
    assert exit_code == _workers.CRASH_EXIT_CODE
    wait_no_pg_advisory_locks(spec)
    ledger = open_ledger(spec)
    row = ledger.get(locator)
    assert (row.state, row.phase) == ("reserved", 3) and ledger.get_consumption(row.key) is None
    assert ledger.recover() == (row.key,)
    assert ledger.get(locator).state == "in_doubt"
    retry = _retry_world(spec, log)
    with pytest.raises(ReservationUnavailableError) as err:
        retry.executor.fetch_observations(call)
    assert err.value.reason_code == "reservation_terminal"
    assert _counts(log) == (1, 1, 1)


def test_kill_after_finalize_commit_is_consumed_and_cannot_be_replayed(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    spec, log, locator, call, _ = _reserve(backend_spec, tmp_path)
    exit_code, _ = _run_one(spec, log, "execute", json.dumps(call.to_dict()), "ledger.finalize.after_commit")
    assert exit_code == _workers.CRASH_EXIT_CODE
    wait_no_pg_advisory_locks(spec)
    ledger = open_ledger(spec)
    row = ledger.get(locator)
    assert row.state == "consumed" and ledger.get_consumption(row.key) is not None
    assert ledger.recover() == ()
    retry = _retry_world(spec, log)
    with pytest.raises(ReservationUnavailableError) as err:
        retry.executor.fetch_observations(call)
    assert err.value.reason_code == "reservation_terminal"
    assert _counts(log) == (1, 1, 1)


def test_concurrent_processes_fetching_one_reservation_dispatch_exactly_once(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    spec, log, locator, call, _ = _reserve(backend_spec, tmp_path)
    outcomes = _run_many(spec, log, "fetch", json.dumps(call.to_dict()), 5)
    assert sorted(o[0] for o in outcomes) == ["ReservationUnavailableError"] * 4 + ["ok"]
    assert {o[1] for o in outcomes if o[0] != "ok"} == {"reservation_already_claimed"}
    assert _counts(log) == (1, 1, 1)
    row = open_ledger(spec).get(locator)
    assert (row.state, row.phase) == ("reserved", 3)


def test_concurrent_full_executions_consume_once_and_reuse_is_rejected_across_processes(
    backend_spec: ProviderBackendSpec, tmp_path: Path,
) -> None:
    spec, log, locator, call, _ = _reserve(backend_spec, tmp_path)
    outcomes = _run_many(spec, log, "execute", json.dumps(call.to_dict()), 4)
    assert [o[0] for o in outcomes].count("ok") == 1
    assert {o[1] for o in outcomes if o[0] != "ok"} <= {"reservation_already_claimed", "reservation_terminal"}
    assert _counts(log) == (1, 1, 1)
    ledger = open_ledger(spec)
    assert ledger.get(locator).state == "consumed"
    exit_code, result = _run_one(spec, log, "reserve")
    assert exit_code == 0 and result == ("ReservationRefusedError", "reservation_conflict")
