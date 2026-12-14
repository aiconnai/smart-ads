"""One verification operation checks each generation once; a new operation rereads every object.

"Once" is strict for row decoding. A manifest may still have its bytes read twice in one
operation: once by a byte-only history check and once as a fully decoded head. That matches the
base behaviour; the bound asserted below is one decode and at most one extra byte read.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hashlib
from typing import Any

import pytest

from smart_ads.adapters.storage import StdlibParquetLandingCodec
from smart_ads.application.curation_pipeline import (
    GlobalDatasetCatalogService, publish_dataset_snapshot, verify_curation_execution,
    verify_dataset_catalog_cut_receipt, verify_dataset_snapshot, verify_generation_manifest,
)
from smart_ads.contracts import ArtifactLocator, ClosedValidationError
from smart_ads.domain.catalog import DatasetCatalogCutReceipt, DatasetSnapshot, GenerationManifest
from smart_ads.domain.curation import CurationExecution
from smart_ads.ports.storage import CellObjectStorePort
from tests.unit.test_curation_and_catalog import CurationWorld, _commit_cut_and_snapshot

# One partition per generation, so each curation's base catalog holds every earlier head.
_METRIC_DATES = ("2026-11-10", "2026-12-01", "2027-01-05", "2027-02-05", "2027-03-05", "2027-04-05", "2027-05-05")
_SHA_MISMATCH = "generation_manifest: Parquet SHA-256 or size mismatch"


class _SpyStore(CellObjectStorePort):
    """Delegating store that counts Parquet reads by object_ref and can corrupt chosen objects."""

    def __init__(self, inner: CellObjectStorePort) -> None:
        self._inner = inner
        self.reads: Counter[str] = Counter()
        self.corrupt: set[str] = set()

    def put_bytes(self, raw: bytes) -> str:
        return self._inner.put_bytes(raw)

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        self.reads[object_ref] += 1
        raw = self._inner.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)
        return b"X" * len(raw) if object_ref in self.corrupt else raw

    def has_object(self, object_ref: str) -> bool:
        return self._inner.has_object(object_ref)

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        return self._inner.put_json_artifact(schema_id, payload)

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        return self._inner.get_json_artifact(locator)


class _SpyCodec(StdlibParquetLandingCodec):
    """Real codec that counts decodes by the Parquet object_ref of the decoded bytes."""

    def __init__(self) -> None:
        super().__init__()
        self.decodes: Counter[str] = Counter()

    def decode_and_verify_landing_rows(self, raw_bytes: bytes, *, expected_partition_key: str) -> Any:
        self.decodes["cell-object:sha256:" + hashlib.sha256(raw_bytes).hexdigest()] += 1
        return super().decode_and_verify_landing_rows(raw_bytes, expected_partition_key=expected_partition_key)


@dataclass(frozen=True)
class _Lineage:
    world: CurationWorld
    head_refs: tuple[str, ...]
    next_gen: GenerationManifest
    next_gen_loc: ArtifactLocator
    next_curation: CurationExecution
    catalog_loc: ArtifactLocator
    catalog_epoch: int
    cut_loc: ArtifactLocator
    cut: DatasetCatalogCutReceipt
    snapshot: DatasetSnapshot


def _parquet_ref(world: CurationWorld, gen_loc: ArtifactLocator) -> str:
    manifest = GenerationManifest.from_dict(world.store.get_json_artifact(gen_loc))
    (pq_loc,) = manifest.parquet_object_locators
    return pq_loc.object_ref


def _build_lineage(committed: int) -> _Lineage:
    """Commit ``committed`` generations, one new partition each, and stage one more on top."""
    world = CurationWorld()
    _, gen_loc = world.build_genesis_generation(tag="g1", metric_date=_METRIC_DATES[0])
    gen_locs = [gen_loc]
    cat, cat_loc, cut, cut_loc, snap, snap_loc = _commit_cut_and_snapshot(
        world, world.catalog_service, gen_loc, step="s1", genesis_loc=world.genesis_loc,
    )
    for k in range(2, committed + 2):
        date = _METRIC_DATES[k - 1]
        _, ev_loc, _, _ = world.store_operational_read(date, tag=f"g{k}", obs_ref=f"observation:g{k}")
        _, gen, gen_loc = world.cur_and_gen(
            tag=f"g{k}", mode="incremental", anchor=date, days=1, ev_locs=(ev_loc,),
            base_cat=cat_loc, snap=snap_loc, cut=cut_loc,
        )
        if k == committed + 1:
            break
        gen_locs.append(gen_loc)
        cat, cat_loc, cut, cut_loc, snap, snap_loc = _commit_cut_and_snapshot(
            world, world.catalog_service, gen_loc, step=f"s{k}",
        )
    curation = CurationExecution.from_dict(world.store.get_json_artifact(gen.curation_execution_locator))
    return _Lineage(
        world, tuple(_parquet_ref(world, loc) for loc in gen_locs), gen, gen_loc, curation,
        cat_loc, cat.catalog_epoch, cut_loc, cut, snap,
    )


@pytest.fixture(scope="module")
def lineage() -> _Lineage:
    return _build_lineage(6)


def _commit_next(lin: _Lineage, store: _SpyStore, codec: _SpyCodec | None) -> None:
    service = GlobalDatasetCatalogService(store, lin.catalog_loc, parquet_codec=codec)
    service.commit_partition_cut(
        cut_id="cut:memo-probe", cas_linearization_id="lin:memo-probe", committed_at_utc="2027-06-01T00:00:00Z",
        expected_old_catalog_locator=lin.catalog_loc, expected_old_catalog_epoch=lin.catalog_epoch,
        generation_manifest_locator=lin.next_gen_loc, new_catalog_id="catalog:memo-probe",
    )


def _publish(lin: _Lineage, store: _SpyStore, codec: _SpyCodec | None) -> None:
    publish_dataset_snapshot(
        snapshot_id="snapshot:memo-probe", created_at="2027-06-01T00:00:00Z",
        cut_receipt_locator=lin.cut_loc, store=store, parquet_codec=codec,
    )


_Operation = Callable[[_Lineage, _SpyStore, _SpyCodec], object]
_OPERATIONS: dict[str, _Operation] = {
    "verify_curation_execution": lambda lin, s, c: verify_curation_execution(lin.next_curation, store=s, parquet_codec=c),
    "verify_generation_manifest": lambda lin, s, c: verify_generation_manifest(lin.next_gen, store=s, parquet_codec=c),
    "verify_dataset_snapshot": lambda lin, s, c: verify_dataset_snapshot(lin.snapshot, store=s, parquet_codec=c),
    "verify_dataset_catalog_cut_receipt": lambda lin, s, c: verify_dataset_catalog_cut_receipt(lin.cut, store=s, parquet_codec=c),
    "publish_dataset_snapshot": lambda lin, s, c: _publish(lin, s, c),
    "publish_dataset_snapshot_without_codec": lambda lin, s, c: _publish(lin, s, None),
    "commit_partition_cut": lambda lin, s, c: _commit_next(lin, s, c),
    "commit_partition_cut_without_codec": lambda lin, s, c: _commit_next(lin, s, None),
}


def _run(lin: _Lineage, operation: _Operation) -> tuple[Counter[str], Counter[str]]:
    store, codec = _SpyStore(lin.world.store), _SpyCodec()
    operation(lin, store, codec)
    return store.reads, codec.decodes


def test_curation_check_reads_and_decodes_each_head_once_per_operation(lineage: _Lineage) -> None:
    expected = Counter(dict.fromkeys(lineage.head_refs, 1))
    for _ in range(2):
        reads, decodes = _run(lineage, _OPERATIONS["verify_curation_execution"])
        assert (reads, decodes) == (expected, expected), "a second operation must reread and redecode every head"


@pytest.mark.parametrize("name", sorted(_OPERATIONS))
def test_each_operation_checks_each_generation_at_most_once(lineage: _Lineage, name: str) -> None:
    first_reads, first_decodes = _run(lineage, _OPERATIONS[name])
    assert set(lineage.head_refs) <= set(first_reads), "every committed generation must still be read"
    for ref, count in first_reads.items():
        assert first_decodes[ref] <= 1, f"{ref} decoded {first_decodes[ref]} times in one operation"
        assert count <= 1 + first_decodes[ref], f"{ref} read {count} times in one operation"
    assert _run(lineage, _OPERATIONS[name]) == (first_reads, first_decodes), "no state may survive an operation"


@pytest.mark.parametrize("name", sorted(_OPERATIONS))
def test_corrupted_middle_generation_is_refused_after_a_clean_operation(lineage: _Lineage, name: str) -> None:
    operation = _OPERATIONS[name]
    store, codec = _SpyStore(lineage.world.store), _SpyCodec()
    operation(lineage, store, codec)
    store.corrupt.add(lineage.head_refs[len(lineage.head_refs) // 2])
    with pytest.raises(ClosedValidationError, match=_SHA_MISMATCH):
        operation(lineage, store, codec)
