"""Off-read-path candidate verification and atomic MCP index swap service (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import threading
from typing import Any

from smart_ads.application.mcp_read_handler import McpVerifiedReadIndex, VerifiedStoreMcpReadHandler
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.scalars import ClosedValidationError, validate_opaque_ref
from smart_ads.domain.catalog import DatasetCatalog
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort
from smart_ads.transports.mcp.gateway import AdmittedMcpRequest, McpReadHandlerPort
from tools.mcp_runtime.served_pointer import (
    ServedPointerRegressionError,
    ServedSnapshotPointer,
    ServedSnapshotPointerStore,
    canonicalize_scope_inventories,
)


@dataclass(frozen=True, slots=True)
class ServedIndexBundle:
    """Immutable binding of one active served pointer and its pre-verified read handler."""

    pointer: ServedSnapshotPointer
    handler: VerifiedStoreMcpReadHandler
    catalog_locator: ArtifactLocator


@dataclass(frozen=True, slots=True)
class ServedStatusSnapshot:
    """Redacted operational readiness status for ``GET /healthz``."""

    ready: bool
    cell_ref: str
    active_served_epoch: int | None
    active_snapshot_digest: str | None
    active_pointer_version: int | None
    effect_authorized: bool = False
    runtime_mode: str = "mcp_runtime_non_production"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "cell_ref": self.cell_ref,
            "active_served_epoch": self.active_served_epoch,
            "active_snapshot_digest": self.active_snapshot_digest,
            "active_pointer_version": self.active_pointer_version,
            "effect_authorized": self.effect_authorized,
            "runtime_mode": self.runtime_mode,
        }


class AtomicMcpReadService(McpReadHandlerPort):
    """Serve verified snapshots lock-free while promoting candidates atomically off the read path."""

    def __init__(
        self,
        cell_ref: str,
        pointer_store: ServedSnapshotPointerStore,
        object_store: CellObjectStorePort,
        *,
        parquet_codec: ParquetLandingCodecPort,
        signature_verifier: P1SignatureVerifierPort | None = None,
        require_signed: bool = True,
    ) -> None:
        self._cell_ref = validate_opaque_ref(cell_ref, field_name="cell_ref", expected_prefix="cell")
        if not isinstance(pointer_store, ServedSnapshotPointerStore):
            raise ClosedValidationError("pointer_store: expected ServedSnapshotPointerStore")
        if not isinstance(object_store, CellObjectStorePort):
            raise ClosedValidationError("object_store: expected CellObjectStorePort")
        if not isinstance(parquet_codec, ParquetLandingCodecPort):
            raise ClosedValidationError("parquet_codec: expected ParquetLandingCodecPort")
        if type(require_signed) is not bool:
            raise ClosedValidationError("require_signed: expected bool")
        self._pointer_store = pointer_store
        self._object_store = object_store
        self._parquet_codec = parquet_codec
        self._signature_verifier = signature_verifier
        self._require_signed = require_signed
        self._lock = threading.RLock()
        self._active: ServedIndexBundle | None = None

    @property
    def cell_ref(self) -> str:
        return self._cell_ref

    def _active_bundle(self) -> ServedIndexBundle | None:
        with self._lock:
            return self._active

    def status_snapshot(self) -> ServedStatusSnapshot:
        bundle = self._active_bundle()
        if bundle is None:
            return ServedStatusSnapshot(False, self._cell_ref, None, None, None)
        return ServedStatusSnapshot(
            True,
            self._cell_ref,
            bundle.pointer.served_epoch,
            bundle.pointer.snapshot_locator.content_digest,
            bundle.pointer.pointer_version,
        )

    def _build_verified_handler(
        self,
        *,
        snapshot_locator: ArtifactLocator,
        registry_locator: ArtifactLocator,
        scope_inventory_locators: Mapping[tuple[str, str, str], Sequence[ArtifactLocator]],
        findings_entries: Sequence[Any],
        summary_report_entries: Sequence[Any],
    ) -> tuple[VerifiedStoreMcpReadHandler, int, ArtifactLocator]:
        index = McpVerifiedReadIndex.build(
            snapshot_locator,
            registry_locator,
            scope_inventory_locators,
            findings_entries,
            summary_report_entries,
            store=self._object_store,
            parquet_codec=self._parquet_codec,
            signature_verifier=self._signature_verifier,
            require_signed=self._require_signed,
        )
        cat_loc = index.active_snapshot.dataset_catalog_locator
        cat_dict = self._object_store.get_json_artifact(cat_loc)
        catalog = DatasetCatalog.from_dict(cat_dict, require_signed=self._require_signed)
        if catalog.cell_ref != self._cell_ref or catalog.catalog_epoch != index.active_snapshot.catalog_epoch:
            raise ClosedValidationError("mcp_runtime: candidate snapshot belongs to wrong cell or epoch")
        return VerifiedStoreMcpReadHandler(index), index.active_snapshot.catalog_epoch, cat_loc

    def _swap_in_memory(
        self,
        pointer: ServedSnapshotPointer,
        handler: VerifiedStoreMcpReadHandler,
        cat_loc: ArtifactLocator,
        *,
        allow_ahead_noop: bool = False,
    ) -> ServedSnapshotPointer:
        with self._lock:
            current = self._active
            if current is not None:
                if pointer.served_epoch < current.pointer.served_epoch:
                    if allow_ahead_noop:
                        return current.pointer
                    raise ServedPointerRegressionError("mcp_runtime: in-memory active epoch regression blocked")
                if pointer.served_epoch == current.pointer.served_epoch:
                    if pointer == current.pointer:
                        return current.pointer
                    raise ServedPointerRegressionError("mcp_runtime: in-memory same-epoch fork rejected")
            self._active = ServedIndexBundle(pointer, handler, cat_loc)
            return pointer

    def _check_not_regressed(self, candidate_epoch: int, pointer: ServedSnapshotPointer | None = None) -> None:
        current = self._active_bundle()
        if current is None:
            return
        if candidate_epoch < current.pointer.served_epoch:
            raise ServedPointerRegressionError("mcp_runtime: candidate epoch precedes active served_epoch")
        if pointer is not None and pointer.served_epoch == current.pointer.served_epoch and pointer != current.pointer:
            raise ServedPointerRegressionError("mcp_runtime: durable pointer forked active served_epoch")

    def promote_snapshot(
        self,
        *,
        snapshot_locator: ArtifactLocator,
        registry_locator: ArtifactLocator,
        scope_inventory_locators: Mapping[tuple[str, str, str], Sequence[ArtifactLocator]],
        promoted_at_utc: str,
        findings_entries: Sequence[Any] = (),
        summary_report_entries: Sequence[Any] = (),
    ) -> ServedSnapshotPointer:
        """Build/verify candidate off the read path, advance durable pointer, then atomically swap active index."""
        if findings_entries or summary_report_entries:
            raise ClosedValidationError(
                "mcp_runtime: non-empty findings_entries or summary_report_entries not persisted in durable pointer"
            )
        canonical_invs = dict(canonicalize_scope_inventories(scope_inventory_locators))
        handler, epoch, cat_loc = self._build_verified_handler(
            snapshot_locator=snapshot_locator,
            registry_locator=registry_locator,
            scope_inventory_locators=canonical_invs,
            findings_entries=(),
            summary_report_entries=(),
        )
        self._check_not_regressed(epoch)
        pointer = self._pointer_store.advance_pointer(
            cell_ref=self._cell_ref,
            served_epoch=epoch,
            snapshot_locator=snapshot_locator,
            registry_locator=registry_locator,
            scope_inventory_locators=canonical_invs,
            promoted_at_utc=promoted_at_utc,
        )
        return self._swap_in_memory(pointer, handler, cat_loc)

    def sync_from_pointer(
        self,
        *,
        findings_entries: Sequence[Any] = (),
        summary_report_entries: Sequence[Any] = (),
    ) -> ServedSnapshotPointer | None:
        """Follow the durable active pointer on a stateless reader instance without shared local disk."""
        if findings_entries or summary_report_entries:
            raise ClosedValidationError(
                "mcp_runtime: non-empty findings_entries or summary_report_entries not persisted in durable pointer"
            )
        current = self._active_bundle()
        pointer = self._pointer_store.read_pointer(self._cell_ref)
        if pointer is None:
            if current is not None:
                raise ServedPointerRegressionError("mcp_runtime: durable pointer disappeared below active epoch")
            latest = self._active_bundle()
            return None if latest is None else latest.pointer
        latest = self._active_bundle()
        if latest is not None:
            if pointer.served_epoch < latest.pointer.served_epoch:
                reread = self._pointer_store.read_pointer(self._cell_ref)
                if reread is not None and reread.served_epoch >= latest.pointer.served_epoch:
                    return latest.pointer
                raise ServedPointerRegressionError("mcp_runtime: candidate epoch precedes active served_epoch")
            if pointer.served_epoch == latest.pointer.served_epoch and pointer != latest.pointer:
                raise ServedPointerRegressionError("mcp_runtime: durable pointer forked active served_epoch")
            if pointer == latest.pointer:
                return latest.pointer
        handler, built_epoch, cat_loc = self._build_verified_handler(
            snapshot_locator=pointer.snapshot_locator,
            registry_locator=pointer.registry_locator,
            scope_inventory_locators=pointer.inventory_mapping(),
            findings_entries=(),
            summary_report_entries=(),
        )
        if built_epoch != pointer.served_epoch:
            raise ClosedValidationError("mcp_runtime: pointer served_epoch disagrees with verified snapshot")
        return self._swap_in_memory(pointer, handler, cat_loc, allow_ahead_noop=True)

    def handle(self, request: AdmittedMcpRequest) -> Mapping[str, Any]:
        """Execute an admitted query against an immutable snapshot captured outside the swap lock."""
        bundle = self._active_bundle()
        if bundle is None:
            raise ClosedValidationError("mcp_runtime: no verified snapshot active")
        return bundle.handler.handle(request)
