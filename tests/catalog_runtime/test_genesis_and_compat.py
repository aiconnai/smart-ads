"""Genesis installation, NOT_INSTALLED factory and v1/legacy byte compatibility (real ledger, real stores)."""
from __future__ import annotations

from pathlib import Path

import pytest

from smart_ads.adapters.storage import FilesystemCellObjectStore, StdlibParquetLandingCodec
from smart_ads.application.curation_pipeline import (
    GlobalDatasetCatalogService, publish_dataset_snapshot, verify_dataset_catalog_cut_receipt,
    verify_dataset_snapshot,
)
from smart_ads.contracts import ClosedValidationError
from smart_ads.domain.catalog import DatasetCatalog
from tests.catalog_runtime._support import (
    BackendSpec, build_ledger, cut_kwargs, incremental_cut_args, new_memory_world, second_generation,
)
from tests.catalog_runtime.conftest import DurableEnv
from tools.catalog_runtime import (
    NOT_INSTALLED, DurableCatalogTransactionService, LedgerError, LedgerNotInstalled,
    build_durable_catalog_service,
)


def test_install_genesis_same_bytes_is_noop_and_other_bytes_are_rejected(env: DurableEnv) -> None:
    assert env.service().install_genesis() is False  # fixture already installed it
    alt = DatasetCatalog("catalog:epoch-0-alt", "cell:ibvi-primary", 0, "2026-11-10T00:00:00Z", ())
    alt_loc = env.world.store.put_json_artifact(DatasetCatalog.SCHEMA, alt.to_dict())
    rejected = DurableCatalogTransactionService(build_ledger(env.spec), env.world.store, alt_loc)
    with pytest.raises(LedgerError, match="genesis differs"):
        rejected.install_genesis()
    with pytest.raises(LedgerError, match="genesis differs"):
        rejected.current_head()
    assert env.service().verify_ledger() == 0


def test_factory_returns_not_installed_without_ports_schema_or_genesis(env: DurableEnv, tmp_path: Path) -> None:
    assert build_durable_catalog_service(ledger=None, store=None, initial_catalog_locator=None) is NOT_INSTALLED
    assert not NOT_INSTALLED
    store = FilesystemCellObjectStore(env.store_root)
    empty = BackendSpec("sqlite", str(tmp_path / "no-schema.sqlite3"))
    assert build_durable_catalog_service(
        ledger=build_ledger(empty), store=store, initial_catalog_locator=env.world.epoch0_loc
    ) is NOT_INSTALLED
    build_ledger(empty).install_schema()
    assert build_durable_catalog_service(
        ledger=build_ledger(empty), store=store, initial_catalog_locator=env.world.epoch0_loc
    ) is NOT_INSTALLED
    installed = build_durable_catalog_service(
        ledger=build_ledger(env.spec), store=store, initial_catalog_locator=env.world.epoch0_loc
    )
    assert installed is not NOT_INSTALLED
    uninstalled = DurableCatalogTransactionService(build_ledger(empty), store, env.world.epoch0_loc)
    with pytest.raises(LedgerNotInstalled):
        uninstalled.commit_partition_cut(**cut_kwargs(env.genesis_args("x")))


def test_receipts_are_byte_identical_to_the_in_memory_service(env: DurableEnv) -> None:
    memory = new_memory_world()
    mem_cat, mem_cat_loc, mem_receipt, mem_receipt_loc = memory.commit_first_cut(memory.catalog_service)

    service = env.service()
    cat, cat_loc, receipt, receipt_loc = env.world.commit_first_cut(service)

    assert (cat_loc, receipt_loc) == (mem_cat_loc, mem_receipt_loc)
    assert cat == mem_cat and receipt == mem_receipt
    assert receipt.to_dict() == mem_receipt.to_dict()
    verify_dataset_catalog_cut_receipt(receipt, store=env.world.store, parquet_codec=env.codec)
    assert service.current_head() == (cat_loc, cat)
    assert service.verify_ledger() == 1


def test_identical_retry_after_success_is_idempotent_and_changed_cut_is_rejected(env: DurableEnv) -> None:
    service = env.service()
    args = env.genesis_args("idem")
    first = service.commit_partition_cut(**cut_kwargs(args))
    assert service.commit_partition_cut(**cut_kwargs(args)) == first
    assert env.service().commit_partition_cut(**cut_kwargs(args)) == first  # restarted process
    assert service.verify_ledger() == 1 and service.current_head()[1].catalog_epoch == 1
    changed = {**args, "new_catalog_id": "catalog:idem-changed"}
    with pytest.raises(ClosedValidationError, match="genesis record is single-use"):
        service.commit_partition_cut(**cut_kwargs(changed))
    assert service.current_head()[1].catalog_epoch == 1


def test_legacy_in_memory_service_continues_from_the_durable_head(env: DurableEnv) -> None:
    service = env.service()
    cat1, cat1_loc, _, cut1_loc = service.commit_partition_cut(**cut_kwargs(env.genesis_args("hand-over")))
    gen2 = second_generation(env.world, cat1_loc, cut1_loc, tag="legacy-dec")
    legacy = GlobalDatasetCatalogService(
        env.world.store, cat1_loc, parquet_codec=env.codec,
        consumed_genesis_digests={env.world.genesis_loc.content_digest},
    )
    kwargs = cut_kwargs(incremental_cut_args(cat1_loc, 1, gen2, "legacy-2"))
    cat2, _, receipt2, receipt2_loc = legacy.commit_partition_cut(**kwargs)
    verify_dataset_catalog_cut_receipt(receipt2, store=env.world.store, parquet_codec=env.codec)
    assert cat2.catalog_epoch == 2 and cat1.catalog_epoch == 1
    assert service.current_head()[1].catalog_epoch == 1  # the legacy service never touched the ledger
    assert receipt2_loc.content_digest != cut1_loc.content_digest


def test_durable_incremental_cut_snapshot_and_chain(env: DurableEnv) -> None:
    service = env.service()
    _, cat1_loc, _, cut1_loc = service.commit_partition_cut(**cut_kwargs(env.genesis_args("inc-1")))
    gen2 = second_generation(env.world, cat1_loc, cut1_loc, tag="durable-dec")
    cat2, cat2_loc, receipt2, receipt2_loc = service.commit_partition_cut(
        **cut_kwargs(incremental_cut_args(cat1_loc, 1, gen2, "inc-2"))
    )
    snap, _ = publish_dataset_snapshot(
        snapshot_id="snapshot:durable-2", created_at="2026-12-02T03:10:00Z", cut_receipt_locator=receipt2_loc,
        store=env.world.store,
    )
    verify_dataset_snapshot(snap, store=env.world.store, parquet_codec=StdlibParquetLandingCodec())
    verify_dataset_catalog_cut_receipt(receipt2, store=env.world.store, parquet_codec=env.codec)
    assert (cat2.catalog_epoch, service.verify_ledger(), service.current_head()) == (2, 2, (cat2_loc, cat2))
    assert service.reconcile().status == "clean"
