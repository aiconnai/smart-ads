"""A tampered ledger or object store fails closed; the head always resolves to digest-verified objects."""
from __future__ import annotations

from pathlib import Path

import pytest

from smart_ads.contracts import ClosedValidationError
from tests.catalog_runtime._support import (
    CRASH_EXIT_CODE, build_ledger, cut_kwargs, exec_raw, incremental_cut_args, second_generation,
)
from tests.catalog_runtime._workers import run_workers
from tests.catalog_runtime.conftest import DurableEnv
from tools.catalog_runtime import DurableCatalogTransactionService, LedgerError, LedgerTamperError

_BOGUS = "sha256:" + "f" * 64
_ROW_TAMPERS = [
    ("UPDATE catalog_cell SET head_digest = ?", (_BOGUS,)),
    ("UPDATE catalog_cell SET chain_digest = ?", (_BOGUS,)),
    ("UPDATE catalog_cell SET head_epoch = 5", ()),
    ("UPDATE catalog_cell SET head_version = 9", ()),
    ("UPDATE catalog_cut SET chain_digest = ? WHERE state = 'committed'", (_BOGUS,)),
    ("UPDATE catalog_cut SET state = 'abandoned' WHERE state = 'committed'", ()),
    ("UPDATE catalog_cut SET new_digest = ? WHERE state = 'committed'", (_BOGUS,)),
    ("DELETE FROM catalog_cut", ()),
]


def _hex_path(env: DurableEnv, digest: str) -> Path:
    return env.store_root / "sha256" / digest.removeprefix("sha256:")


@pytest.mark.parametrize(("sql", "params"), _ROW_TAMPERS)
def test_tampered_cell_or_cut_rows_fail_closed_everywhere(env: DurableEnv, sql: str, params: tuple[str, ...]) -> None:
    service = env.service()
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("victim")))
    assert service.verify_ledger() == 1

    exec_raw(env.spec, sql, params)

    restarted = env.service()
    with pytest.raises(LedgerTamperError):
        restarted.commit_partition_cut(**cut_kwargs(env.genesis_args("victim")))
    for operation in (restarted.current_head, restarted.verify_ledger, restarted.reconcile):
        with pytest.raises(LedgerTamperError):
            operation()
    with pytest.raises(LedgerTamperError):
        restarted.commit_partition_cut(**cut_kwargs(env.genesis_args("after-tamper")))


def test_missing_or_forged_genesis_consumption_fails_closed(env: DurableEnv) -> None:
    service = env.service()
    service.commit_partition_cut(**cut_kwargs(env.genesis_args("victim")))

    exec_raw(env.spec, "DELETE FROM catalog_genesis_consumption")
    for operation in (service.verify_ledger, service.reconcile):
        with pytest.raises(LedgerTamperError, match="genesis consumption"):
            operation()

    exec_raw(
        env.spec, "INSERT INTO catalog_genesis_consumption (genesis_digest, cell_ref, cut_id) VALUES (?, ?, ?)",
        (env.world.genesis_loc.content_digest, service.cell_ref, "cut:victim"),
    )
    assert service.verify_ledger() == 1  # restored exactly: consistent again
    exec_raw(
        env.spec, "INSERT INTO catalog_genesis_consumption (genesis_digest, cell_ref, cut_id) VALUES (?, ?, ?)",
        (_BOGUS, service.cell_ref, "cut:ghost"),
    )
    with pytest.raises(LedgerTamperError, match="genesis consumption"):
        service.verify_ledger()


def test_head_resolves_to_digest_verified_objects_or_fails_closed(env: DurableEnv) -> None:
    service = env.service()
    catalog, cat_loc, receipt, receipt_loc = service.commit_partition_cut(**cut_kwargs(env.genesis_args("objects")))
    assert service.current_head() == (cat_loc, catalog) and service.verify_ledger() == 1

    receipt_file = _hex_path(env, receipt_loc.content_digest)
    saved = receipt_file.read_bytes()
    receipt_file.unlink()  # missing receipt object
    with pytest.raises(ClosedValidationError, match="missing"):
        service.verify_ledger()
    receipt_file.write_bytes(saved)
    receipt_file.chmod(0o444)
    assert service.verify_ledger() == 1

    head_file = _hex_path(env, cat_loc.content_digest)
    original = head_file.read_bytes()
    head_file.chmod(0o644)
    head_file.write_bytes(original[:-1] + (b"x" if original[-1:] != b"x" else b"y"))  # flipped byte
    with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
        service.current_head()
    with pytest.raises(ClosedValidationError):
        service.reconcile()
    head_file.write_bytes(original)
    head_file.chmod(0o444)
    assert service.current_head() == (cat_loc, catalog) and receipt.cut_id == "cut:objects"


@pytest.mark.parametrize("artifact", ["consumption", "generation"])
@pytest.mark.parametrize("damage", ["missing", "corrupt"])
def test_recovery_and_retry_require_intact_cut_objects(env: DurableEnv, artifact: str, damage: str) -> None:
    kwargs = cut_kwargs(env.genesis_args("recovery"))
    result = env.service().commit_partition_cut(**kwargs)
    target = result[2].genesis_consumption_locator if artifact == "consumption" else env.gen_loc
    path = _hex_path(env, target.content_digest)
    original = path.read_bytes()
    path.unlink()
    if damage == "corrupt":
        path.write_bytes(b"{}")

    without_codec = DurableCatalogTransactionService(build_ledger(env.spec), env.world.store, env.world.epoch0_loc)
    for service in (env.service(), without_codec):
        for operation in (service.reconcile, service.verify_ledger):
            with pytest.raises(ClosedValidationError, match="missing|SHA-256 mismatch"):
                operation()
        with pytest.raises(ClosedValidationError, match="missing|SHA-256 mismatch"):
            service.commit_partition_cut(**kwargs)

    path.write_bytes(original)
    path.chmod(0o444)
    restored = env.service()
    assert restored.reconcile().status == "clean"
    assert restored.commit_partition_cut(**kwargs) == result
    assert restored.verify_ledger() == 1


def test_incremental_retry_and_recovery_require_genesis_consumption(env: DurableEnv) -> None:
    service = env.service()
    _, first, receipt, cut = service.commit_partition_cut(**cut_kwargs(env.genesis_args("first")))
    generation = second_generation(env.world, first, cut)
    kwargs = cut_kwargs(incremental_cut_args(first, 1, generation, "next"))
    service.commit_partition_cut(**kwargs)
    _hex_path(env, receipt.genesis_consumption_locator.content_digest).unlink()
    restarted = env.service()
    with pytest.raises(ClosedValidationError, match="missing"):
        restarted.reconcile()
    with pytest.raises(ClosedValidationError, match="missing"):
        restarted.commit_partition_cut(**kwargs)


def test_tampered_pinned_intent_cannot_be_completed_by_a_retry(env: DurableEnv) -> None:
    args = env.genesis_args("pinned")
    _, codes = run_workers(env.spec, env.store_root, env.initial_digest, [args], fault_point="after_intent", expect_crash=True)
    assert codes == [CRASH_EXIT_CODE]

    exec_raw(env.spec, "UPDATE catalog_cut SET generation_digest = ? WHERE state = 'intent'", (_BOGUS,))

    service = env.service()
    assert service.reconcile().status == "intent_pending"  # head and chain are untouched
    with pytest.raises(LedgerError, match="duplicate"):
        service.commit_partition_cut(**cut_kwargs(args))
    assert service.current_head()[1].catalog_epoch == 0


def test_recovery_checks_each_incremental_history_once_per_snapshot(env: DurableEnv, monkeypatch) -> None:
    from smart_ads.application import curation_pipeline as pipeline

    service = env.service()
    _, head, _, cut = service.commit_partition_cut(**cut_kwargs(env.genesis_args("initial")))
    parent = env.gen_loc
    for epoch in (1, 2):
        tag = f"replace-{epoch}"
        _, snap = pipeline.publish_dataset_snapshot(
            snapshot_id=f"snapshot:{tag}", created_at="2026-11-11T03:10:00Z", cut_receipt_locator=cut, store=env.world.store,
        )
        _, evidence, _, _ = env.world.store_operational_read(
            "2026-11-10", tag=tag, obs_ref=f"observation:{tag}",
        )
        _, _, parent = env.world.cur_and_gen(
            tag=tag, mode="incremental", anchor="2026-11-10", days=1, ev_locs=(evidence,),
            base_cat=head, snap=snap, cut=cut, hist=(parent,), parent=parent,
        )
        _, head, _, cut = service.commit_partition_cut(**cut_kwargs(incremental_cut_args(head, epoch, parent, tag)))

    verify_history = pipeline._verify_incremental_curation_history
    visits = []

    def count_history(curation, *args, **kwargs):
        visits.append(curation.locator().object_ref)
        return verify_history(curation, *args, **kwargs)

    monkeypatch.setattr(pipeline, "_verify_incremental_curation_history", count_history)
    without_codec = DurableCatalogTransactionService(build_ledger(env.spec), env.world.store, env.world.epoch0_loc)
    for reader in (service, without_codec):
        visits.clear()
        assert reader.reconcile().status == "clean"
        assert len(visits) == len(set(visits)) == 2

    _hex_path(env, env.gen_loc.content_digest).unlink()
    for reader in (service, without_codec):
        with pytest.raises(ClosedValidationError, match="missing"):
            reader.reconcile()
