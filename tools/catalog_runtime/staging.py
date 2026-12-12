"""Read-through staging object store (NON-PRODUCTION).

The real ``GlobalDatasetCatalogService`` persists its cut objects as a side effect of
``commit_partition_cut``.  The durable service must pin the exact receipt digest in the ledger BEFORE any
cut object reaches the durable store, so the real service is first run against this overlay: reads fall
through to the durable store, writes are only recorded.  The recorded writes are replayed afterwards (all
writes are content-addressed, immutable and therefore idempotent).
"""
from __future__ import annotations

from collections.abc import Mapping
import copy
from dataclasses import dataclass
from typing import Any

from smart_ads.adapters.storage import InMemoryCellObjectStore
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.ports.storage import CellObjectStorePort


@dataclass(frozen=True, slots=True)
class StagedPut:
    """One recorded write: a JSON artifact (``schema_id`` set) or raw bytes (``schema_id`` is ``None``)."""

    schema_id: str | None
    payload: Any

    def apply(self, store: CellObjectStorePort) -> str:
        """Replay this write on ``store`` and return the stored object ref."""
        if self.schema_id is None:
            return store.put_bytes(self.payload)
        return store.put_json_artifact(self.schema_id, self.payload).object_ref


class StagingCellObjectStore(CellObjectStorePort):
    """Overlay store: reads hit staged writes first, then ``base``; writes never reach ``base``."""

    def __init__(self, base: CellObjectStorePort) -> None:
        self._base = base
        self._overlay = InMemoryCellObjectStore()
        self._staged: list[StagedPut] = []

    @property
    def staged(self) -> tuple[StagedPut, ...]:
        """Recorded writes in the order the real service issued them."""
        return tuple(self._staged)

    def put_bytes(self, raw: bytes) -> str:
        ref = self._overlay.put_bytes(raw)
        self._staged.append(StagedPut(None, raw))
        return ref

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        if self._overlay.has_object(object_ref):
            return self._overlay.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)
        return self._base.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)

    def has_object(self, object_ref: str) -> bool:
        return self._overlay.has_object(object_ref) or self._base.has_object(object_ref)

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        locator = self._overlay.put_json_artifact(schema_id, payload)
        self._staged.append(StagedPut(schema_id, copy.deepcopy(dict(payload))))
        return locator

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        if self._overlay.has_object(locator.object_ref):
            return self._overlay.get_json_artifact(locator)
        return self._base.get_json_artifact(locator)


__all__ = ["StagedPut", "StagingCellObjectStore"]
