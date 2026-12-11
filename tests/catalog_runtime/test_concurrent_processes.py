"""Cross-process linearization: spawned processes share one ledger and one filesystem object store."""
from __future__ import annotations

from typing import Any

import pytest

from smart_ads.application.curation_pipeline import verify_dataset_catalog_cut_receipt
from smart_ads.contracts import ClosedValidationError
from tests.catalog_runtime._support import build_ledger, cut_kwargs, incremental_cut_args, second_generation
from tests.catalog_runtime._workers import run_workers
from tests.catalog_runtime.conftest import DurableEnv

_RACERS = 8
_LOSER_TYPES = frozenset({"LedgerError", "CasConflict", "ClosedValidationError"})


def _split(results: list[tuple[Any, ...]]) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]]]:
    return [r for r in results if r[0] == "ok"], [r for r in results if r[0] == "err"]


def _assert_losers_fail_closed(losers: list[tuple[Any, ...]]) -> None:
    for _, cut_id, type_name, message in losers:
        assert type_name in _LOSER_TYPES, (cut_id, type_name, message)
        assert any(word in message for word in ("stale", "genesis", "duplicate", "pending")), message


def test_eight_processes_race_on_the_same_epoch0_head_exactly_one_commits(env: DurableEnv) -> None:
    args = [env.genesis_args(f"race0-{i}") for i in range(_RACERS)]
    results, exit_codes = run_workers(env.spec, env.store_root, env.initial_digest, args)

    winners, losers = _split(results)
    assert exit_codes == [0] * _RACERS
    assert len(winners) == 1 and len(losers) == _RACERS - 1
    _assert_losers_fail_closed(losers)

    service = env.service()
    locator, catalog = service.current_head()
    assert catalog.catalog_epoch == 1  # exactly +1, never +2
    assert service.verify_ledger() == 1 and service.reconcile().status == "clean"
    winner_cut = winners[0][1]
    row = build_ledger(env.spec).read_cut(winner_cut)
    assert row is not None and row.state == "committed" and row.new_digest == locator.content_digest
    assert row.receipt_digest == winners[0][2]
    for loser in losers:
        assert build_ledger(env.spec).read_cut(loser[1]) is None  # no torn intent left behind


def test_eight_processes_race_on_an_epoch1_head_exactly_one_commits(env: DurableEnv) -> None:
    service = env.service()
    _, cat1_loc, _, cut1_loc = service.commit_partition_cut(**cut_kwargs(env.genesis_args("base")))
    gen2 = second_generation(env.world, cat1_loc, cut1_loc, tag="race-dec")
    args = [incremental_cut_args(cat1_loc, 1, gen2, f"race1-{i}") for i in range(_RACERS)]

    results, exit_codes = run_workers(env.spec, env.store_root, env.initial_digest, args)

    winners, losers = _split(results)
    assert exit_codes == [0] * _RACERS
    assert len(winners) == 1 and len(losers) == _RACERS - 1
    _assert_losers_fail_closed(losers)
    _, catalog = service.current_head()
    assert catalog.catalog_epoch == 2
    assert service.verify_ledger() == 2 and service.reconcile().status == "clean"


def test_concurrent_identical_requests_converge_to_one_commit(env: DurableEnv) -> None:
    args = [env.genesis_args("same")] * 4
    results, exit_codes = run_workers(env.spec, env.store_root, env.initial_digest, args)

    winners, losers = _split(results)
    assert exit_codes == [0] * 4 and len(winners) == 4 and not losers
    assert len({w[2] for w in winners}) == 1  # every success reports the same receipt digest
    service = env.service()
    assert service.current_head()[1].catalog_epoch == 1 and service.verify_ledger() == 1


def test_genesis_is_single_use_across_processes_and_restarts(env: DurableEnv) -> None:
    first, codes = run_workers(env.spec, env.store_root, env.initial_digest, [env.genesis_args("once")])
    assert codes == [0] and first[0][0] == "ok"

    second, codes = run_workers(env.spec, env.store_root, env.initial_digest, [env.genesis_args("twice")])
    assert codes == [0] and second[0][0] == "err" and _LOSER_TYPES >= {second[0][2]}

    restarted = env.service()  # new connection, new store handle: nothing is remembered in memory
    with pytest.raises(ClosedValidationError, match="genesis|stale"):
        restarted.commit_partition_cut(**cut_kwargs(env.genesis_args("thrice")))

    cell, cuts, consumption, open_cut = build_ledger(env.spec).snapshot(restarted.cell_ref)
    assert cell is not None and open_cut is None and len(cuts) == 1
    assert list(consumption) == [env.world.genesis_loc.content_digest] and consumption[env.world.genesis_loc.content_digest] == "cut:once"
    _, _, receipt, _ = restarted.commit_partition_cut(**cut_kwargs(env.genesis_args("once")))  # idempotent
    verify_dataset_catalog_cut_receipt(receipt, store=env.world.store, parquet_codec=env.codec)


def test_postgres_transactions_bound_waits(backend_spec) -> None:
    from tests.catalog_runtime._support import build_ledger

    ledger = build_ledger(backend_spec)
    if ledger.dialect.name == "postgresql":
        for write in (False, True):
            with ledger.transaction(write=write) as tx:
                assert tx.query("SHOW lock_timeout") == [("5s",)]
                assert tx.query("SHOW statement_timeout") == [("15s",)]
    else:
        with ledger.transaction(write=True) as tx:
            assert tx.query("PRAGMA busy_timeout")[0][0] > 0
