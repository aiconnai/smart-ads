"""Kill-at-every-fault-point recovery, ambiguous commit outcomes, abandonment and restart reconciliation."""
from __future__ import annotations

from typing import Any

import pytest

from smart_ads.adapters.storage import FilesystemCellObjectStore
from smart_ads.application.curation_pipeline import verify_dataset_catalog_cut_receipt
from smart_ads.contracts import ClosedValidationError
from smart_ads.domain.catalog import DatasetCatalogGenesisRecord
from tests.catalog_runtime._support import (
    CRASH_EXIT_CODE, BackendSpec, build_ledger, cut_kwargs, incremental_cut_args, second_generation,
)
from tests.catalog_runtime._workers import run_workers
from tests.catalog_runtime.conftest import DurableEnv
from tools.catalog_runtime import AmbiguousCutPending, CatalogLedger, DurableCatalogTransactionService, LedgerError

# fault point -> (ledger state of the cut, head epoch, new catalog and receipt present in the store)
_CRASH_MATRIX = [
    ("after_dry_run", None, 0, None),
    ("after_intent", "intent", 0, False),
    ("after_object_1", "intent", 0, False),
    ("after_objects", "intent", 0, True),
    ("before_tx2", "intent", 0, True),
    ("tx2_before_commit", "intent", 0, True),
    ("after_commit", "committed", 1, True),
]


class _Flaky:
    """Connection-factory proxy that loses the outcome of the next COMMIT, before or after it is applied."""

    def __init__(self, inner: Any) -> None:
        self._inner, self.mode = inner, None

    def __call__(self) -> Any:
        return _FlakyConn(self._inner(), self)


class _FlakyConn:
    def __init__(self, conn: Any, owner: _Flaky) -> None:
        self._conn, self._owner = conn, owner

    def cursor(self) -> Any:
        return _FlakyCursor(self._conn.cursor(), self._owner)

    def close(self) -> None:
        self._conn.close()


class _FlakyCursor:
    def __init__(self, cur: Any, owner: _Flaky) -> None:
        self._cur, self._owner = cur, owner

    def execute(self, sql: str, params: Any = ()) -> Any:
        if sql == "COMMIT" and self._owner.mode is not None:
            mode, self._owner.mode = self._owner.mode, None
            if mode == "before_apply":
                raise OSError("injected: COMMIT lost before it was applied")
            self._cur.execute(sql, params)
            raise OSError("injected: COMMIT acknowledgement lost after it was applied")
        return self._cur.execute(sql, params)

    def fetchall(self) -> Any:
        return self._cur.fetchall()

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    @property
    def statusmessage(self) -> str | None:
        return getattr(self._cur, "statusmessage", None)  # sqlite3 cursors have none

    def close(self) -> None:
        self._cur.close()


def _flaky_service(env: DurableEnv, arm_at: str, mode: str) -> DurableCatalogTransactionService:
    base = build_ledger(env.spec)
    flaky = _Flaky(base.raw_connection)
    armed: list[bool] = []

    def hook(point: str) -> None:  # one-shot: the retry on the same service must not be sabotaged again
        if point == arm_at and not armed:
            armed.append(True)
            flaky.mode = mode

    return DurableCatalogTransactionService(
        CatalogLedger(flaky, base.dialect), FilesystemCellObjectStore(env.store_root), env.world.epoch0_loc,
        parquet_codec=env.codec, fault_hook=hook,
    )


def _state(spec: BackendSpec, cut_id: str) -> str | None:
    row = build_ledger(spec).read_cut(cut_id)
    return None if row is None else row.state


def _assert_different_cut_is_rejected_without_writes(env: DurableEnv, service: Any) -> None:
    before = set(env.world.store.iter_object_refs())
    with pytest.raises(ClosedValidationError, match="genesis|pending|stale"):
        service.commit_partition_cut(**cut_kwargs(env.genesis_args("other-cut")))
    assert set(env.world.store.iter_object_refs()) == before
    assert _state(env.spec, "cut:other-cut") is None


@pytest.mark.parametrize(("point", "state", "epoch", "present"), _CRASH_MATRIX)
def test_kill_at_each_fault_point_never_tears_state_and_identical_retry_completes(
    env: DurableEnv, point: str, state: str | None, epoch: int, present: bool | None,
) -> None:
    args = env.genesis_args("crash")
    _, exit_codes = run_workers(env.spec, env.store_root, env.initial_digest, [args], fault_point=point, expect_crash=True)
    assert exit_codes == [CRASH_EXIT_CODE]

    restarted = env.service()
    assert _state(env.spec, "cut:crash") == state
    report = restarted.reconcile()  # chain replay + head and receipt objects re-verified in the store
    assert report.head_epoch == epoch and report.committed_cuts == epoch
    if state == "intent":
        assert (report.status, report.open_cut_id, report.objects_present) == ("intent_pending", "cut:crash", present)
        _assert_different_cut_is_rejected_without_writes(env, restarted)
    else:
        assert report.status == "clean"

    _, _, receipt, _ = restarted.commit_partition_cut(**cut_kwargs(args))
    assert receipt.new_catalog_epoch == 1 and _state(env.spec, "cut:crash") == "committed"
    assert restarted.verify_ledger() == 1 and restarted.current_head()[1].catalog_epoch == 1
    verify_dataset_catalog_cut_receipt(receipt, store=env.world.store, parquet_codec=env.codec)
    assert restarted.reconcile().status == "clean"


def test_kill_during_an_epoch1_cut_keeps_the_old_head_until_the_identical_retry(env: DurableEnv) -> None:
    service = env.service()
    _, cat1_loc, _, cut1_loc = service.commit_partition_cut(**cut_kwargs(env.genesis_args("base")))
    gen2 = second_generation(env.world, cat1_loc, cut1_loc, tag="crash-dec")
    args = incremental_cut_args(cat1_loc, 1, gen2, "crash-2")
    _, codes = run_workers(env.spec, env.store_root, env.initial_digest, [args], fault_point="after_objects", expect_crash=True)
    assert codes == [CRASH_EXIT_CODE]

    assert service.current_head()[0] == cat1_loc and service.reconcile().status == "intent_pending"
    with pytest.raises(ClosedValidationError, match="pending"):
        service.commit_partition_cut(**cut_kwargs(incremental_cut_args(cat1_loc, 1, gen2, "other-2")))
    cat2, _, _, _ = service.commit_partition_cut(**cut_kwargs(args))
    assert cat2.catalog_epoch == 2 and service.verify_ledger() == 2


@pytest.mark.parametrize("mode", ["after_apply", "before_apply"])
def test_lost_commit_ack_in_the_second_transaction_is_resolved_by_rereading_the_ledger(env: DurableEnv, mode: str) -> None:
    args = env.genesis_args("ack")
    service = _flaky_service(env, "tx2_before_commit", mode)
    if mode == "after_apply":
        _, _, receipt, _ = service.commit_partition_cut(**cut_kwargs(args))  # applied: success, not an error
        assert receipt.cut_id == "cut:ack" and _state(env.spec, "cut:ack") == "committed"
        return
    with pytest.raises(AmbiguousCutPending, match="pending"):
        service.commit_partition_cut(**cut_kwargs(args))
    assert _state(env.spec, "cut:ack") == "intent"
    assert env.service().reconcile().status == "intent_pending"
    _, _, receipt, _ = service.commit_partition_cut(**cut_kwargs(args))
    assert receipt.new_catalog_epoch == 1 and env.service().verify_ledger() == 1


@pytest.mark.parametrize("mode", ["after_apply", "before_apply"])
def test_lost_commit_ack_in_the_intent_transaction_never_loses_or_duplicates_the_cut(env: DurableEnv, mode: str) -> None:
    args = env.genesis_args("ack1")
    service = _flaky_service(env, "after_dry_run", mode)
    if mode == "after_apply":
        service.commit_partition_cut(**cut_kwargs(args))  # intent was applied: the commit continues to success
        assert _state(env.spec, "cut:ack1") == "committed"
    else:
        with pytest.raises(LedgerError, match="not recorded"):
            service.commit_partition_cut(**cut_kwargs(args))
        assert _state(env.spec, "cut:ack1") is None
        service.commit_partition_cut(**cut_kwargs(args))
    assert env.service().verify_ledger() == 1


def test_store_write_failure_leaves_a_pinned_intent_and_only_the_identical_retry_completes(env: DurableEnv) -> None:
    def failing(point: str) -> None:
        if point == "after_object_1":
            raise OSError("injected object store outage")

    args = env.genesis_args("outage")
    with pytest.raises(AmbiguousCutPending, match="pending") as excinfo:
        env.service(hook=failing).commit_partition_cut(**cut_kwargs(args))
    assert "injected" not in str(excinfo.value)  # driver/OS error text is redacted to its type
    report = env.service().reconcile()
    assert (report.status, report.objects_present) == ("intent_pending", False)
    _assert_different_cut_is_rejected_without_writes(env, env.service())
    env.service().commit_partition_cut(**cut_kwargs(args))
    assert env.service().verify_ledger() == 1


def test_abandon_burns_ids_and_genesis_and_recovery_needs_a_new_genesis_record(env: DurableEnv) -> None:
    args = env.genesis_args("doomed")
    _, codes = run_workers(env.spec, env.store_root, env.initial_digest, [args], fault_point="after_intent", expect_crash=True)
    assert codes == [CRASH_EXIT_CODE]
    service = env.service()
    assert service.reconcile().status == "intent_pending"
    with pytest.raises(LedgerError, match="acknowledge_burn"):
        service.abandon_open_intent(cut_id="cut:doomed", acknowledge_burn=False)
    with pytest.raises(LedgerError, match="no open intent"):
        service.abandon_open_intent(cut_id="cut:unknown", acknowledge_burn=True)
    service.abandon_open_intent(cut_id="cut:doomed", acknowledge_burn=True)
    assert service.reconcile().status == "clean" and _state(env.spec, "cut:doomed") == "abandoned"

    for reused in (args, env.genesis_args("fresh-ids")):  # identical bytes and new ids are both refused
        with pytest.raises(ClosedValidationError, match="duplicate|single-use"):
            service.commit_partition_cut(**cut_kwargs(reused))
    with pytest.raises(LedgerError, match="no open intent"):
        service.abandon_open_intent(cut_id="cut:doomed", acknowledge_burn=True)

    world = env.world
    record = DatasetCatalogGenesisRecord(
        "genesis:cell-ibvi-002", "cell:ibvi-primary", world.run_loc, world.epoch0_loc,
        world.epoch0_loc.content_digest, "authority:bootstrap-root", "2026-11-10T00:02:00Z",
    )
    world.genesis_loc = world.store.put_json_artifact(DatasetCatalogGenesisRecord.SCHEMA, record.to_dict())
    _, gen_loc = world.build_genesis_generation(tag="second-genesis")
    recovered = {**env.genesis_args("recovered"), "generation_digest": gen_loc.content_digest}
    _, _, receipt, _ = service.commit_partition_cut(**cut_kwargs(recovered))
    verify_dataset_catalog_cut_receipt(receipt, store=world.store, parquet_codec=env.codec)
    assert service.verify_ledger() == 1 and service.current_head()[1].catalog_epoch == 1


def test_committed_cut_cannot_be_abandoned(env: DurableEnv) -> None:
    service = env.service()
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("final")))
    with pytest.raises(LedgerError, match="no open intent"):
        service.abandon_open_intent(cut_id="cut:final", acknowledge_burn=True)
    assert _state(env.spec, "cut:final") == "committed"
