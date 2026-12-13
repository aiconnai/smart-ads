"""Operation-scoped, read-only verification of stored artifacts and dataset snapshots."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from smart_ads.application.curation_pipeline import (
    _ParquetDecodeCache, _VerifiedModelCache, _decode_manifest_parquet_objects, _load_p1, _require_parquet_codec,
    _require_store_and_bool, _verify_dataset_snapshot_with_cache, verify_dataset_snapshot as verify_dataset_snapshot,
)
from smart_ads.application.predecessor_validators import (
    PREDECESSOR_P1_DOMAIN_PREFIXES, _invoke_sig_verifier, verify_stored_migration_run_context,
)
from smart_ads.contracts.effects import _typed_locator
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping
from smart_ads.contracts.schemas import AnalyticsLandingRow
from smart_ads.domain.catalog import DatasetCatalogCutReceipt, DatasetSnapshot, GenerationManifest, compute_logical_rows_digest
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort


class ReadOnlyArtifactStore(CellObjectStorePort):
    """Recheck JCS digests on every read. Memoize successful P1 checks and ``_load_p1`` models for one operation.

    DuckDB can require signed *inputs* via its typed parsers without a verifier.
    With a verifier, check every profiled envelope in strict mode and every signed
    envelope in optional mode. A verifier must preserve the canonical envelope.
    Snapshot reads additionally require a verifier in strict mode, as does seam parity.
    """

    def __init__(
        self, store: CellObjectStorePort, *, signature_verifier: P1SignatureVerifierPort | None, require_signed: bool
    ) -> None:
        self._store = _require_store_and_bool(store, require_signed)
        if signature_verifier is not None and (
            not isinstance(signature_verifier, P1SignatureVerifierPort)
            or not callable(getattr(signature_verifier, "verify_p1_envelope_signature", None))
        ):
            raise ClosedValidationError("signature_verifier: expected P1SignatureVerifierPort")
        self._signature_verifier = signature_verifier
        self._require_signed = require_signed
        self._verified_p1: set[tuple[str, str]] = set()
        self._model_cache = _VerifiedModelCache()

    def put_bytes(self, raw: bytes) -> str:
        raise ClosedValidationError("read-only verification store forbids put_bytes")

    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        try:
            return self._store.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)
        except ClosedValidationError:
            raise
        except Exception as exc:
            raise ClosedValidationError(f"store.get_bytes failed: {exc}") from exc

    def has_object(self, object_ref: str) -> bool:
        return self._store.has_object(object_ref)

    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
        raise ClosedValidationError("read-only verification store forbids put_json_artifact")

    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        return self._read_json_artifact(locator)[0]

    # Retain the original method so custom public reads always take precedence.
    _default_json_reader = get_json_artifact

    def _uses_default_json_reader(self) -> bool:
        return (
            "get_json_artifact" not in vars(self)
            and type(self).get_json_artifact is ReadOnlyArtifactStore._default_json_reader
        )

    def _read_json_artifact(self, locator: ArtifactLocator) -> tuple[dict[str, Any], bytes]:
        """Return the fresh envelope and the canonical bytes verified on this read."""
        if type(locator) is not ArtifactLocator:
            raise ClosedValidationError("locator: expected ArtifactLocator")
        checked_loc = ArtifactLocator.from_dict(locator.to_dict())
        try:
            raw_obj = self._store.get_json_artifact(checked_loc)
        except ClosedValidationError:
            raise
        except Exception as exc:
            raise ClosedValidationError(f"store.get_json_artifact failed: {exc}") from exc
        raw_dict = dict(require_mapping(raw_obj, label="store.get_json_artifact"))
        canonical = canonicalize_jcs(raw_dict)
        if ArtifactLocator.for_canonical_bytes(checked_loc.artifact_type, canonical) != checked_loc:
            raise ClosedValidationError("store.get_json_artifact: Layer-3 canonical digest mismatch")
        domain_prefix = ADR_P1_DOMAIN_PREFIXES.get(checked_loc.artifact_type) or PREDECESSOR_P1_DOMAIN_PREFIXES.get(
            checked_loc.artifact_type
        )
        if self._signature_verifier is not None and domain_prefix is not None:
            should_verify = self._require_signed or (
                "integrity" in raw_dict and P1Integrity.from_dict(raw_dict["integrity"]).is_signed
            )
            memo_key = (checked_loc.artifact_type, checked_loc.content_digest)
            if should_verify and memo_key not in self._verified_p1:
                _invoke_sig_verifier(
                    self._signature_verifier, envelope=raw_dict, domain_prefix=domain_prefix, store=self._store,
                )
                # A callback sees the mutable envelope. Recheck it before memoizing success.
                if canonicalize_jcs(raw_dict) != canonical:
                    raise ClosedValidationError("store.get_json_artifact: resolved JSON digest mismatch after verification")
                self._verified_p1.add(memo_key)
        return raw_dict, canonical

    def verify_run_context(self, locator: ArtifactLocator) -> dict[str, Any]:
        self.get_json_artifact(locator)
        return verify_stored_migration_run_context(
            self._store, locator, signature_verifier=self._signature_verifier, require_signed=self._require_signed,
        )


@dataclass(frozen=True, slots=True)
class VerifiedSnapshot:
    locator: ArtifactLocator
    snapshot: DatasetSnapshot
    run_locator: ArtifactLocator
    tenant_ref: str


@dataclass(frozen=True, slots=True)
class SnapshotLineage:
    generations: Mapping[bytes, GenerationManifest]
    active_keys: frozenset[bytes]
    rows_by_ref: Mapping[str, tuple[AnalyticsLandingRow, ...]]

    def rows_for(self, key: bytes) -> tuple[AnalyticsLandingRow, ...]:
        """Return decoded rows for a canonical generation locator key."""
        return self.rows_by_ref[self.generations[key].locator().object_ref]


class VerifiedSnapshotReader:
    """Create one per operation. Never retain the reader in an index or a handler."""

    def __init__(
        self, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort,
        signature_verifier: P1SignatureVerifierPort | None, require_signed: bool,
    ) -> None:
        self.store = ReadOnlyArtifactStore(store, signature_verifier=signature_verifier, require_signed=require_signed)
        self.parquet_codec = _require_parquet_codec(parquet_codec)
        if require_signed and signature_verifier is None:
            raise ClosedValidationError("signature_verifier: P1SignatureVerifierPort required when require_signed=True")
        self.require_signed = require_signed
        self._snapshots: dict[bytes, VerifiedSnapshot] = {}
        self._decoded_parquet = _ParquetDecodeCache()

    @property
    def run_context_locators(self) -> frozenset[ArtifactLocator]:
        return frozenset(entry.run_locator for entry in self._snapshots.values())

    def snapshot(
        self, locator: ArtifactLocator, *, expected_tenant_ref: str | None = None, label: str = "snapshot_locator",
    ) -> VerifiedSnapshot:
        """Verify the snapshot, cut and migration context. Check tenant binding even on a cache hit."""
        checked = _typed_locator(locator, field_name=label, expected_type=DatasetSnapshot.SCHEMA)
        key = canonicalize_jcs(checked.to_dict())
        entry = self._snapshots.get(key)
        if entry is None:
            raw = _load_p1(self.store, checked, DatasetSnapshot, field_name=label, require_signed=self.require_signed)
            snapshot = _verify_dataset_snapshot_with_cache(
                raw, store=self.store, parquet_codec=self.parquet_codec, require_signed=self.require_signed,
                decode_cache=self._decoded_parquet,
            )
            cut = _load_p1(
                self.store, snapshot.catalog_cut_receipt_locator, DatasetCatalogCutReceipt,
                field_name="snapshot.catalog_cut_receipt_locator", require_signed=self.require_signed,
            )
            run = self.store.verify_run_context(cut.migration_run_context_locator)
            entry = VerifiedSnapshot(checked, snapshot, cut.migration_run_context_locator, run["tenant_ref"])
        if expected_tenant_ref is not None and entry.tenant_ref != expected_tenant_ref:
            raise ClosedValidationError(f"{label}: migration_run_context.tenant_ref mismatch")
        self._snapshots[key] = entry
        return entry

    def _load_generation(
        self, locator: ArtifactLocator, *, active_partition: str | None = None,
    ) -> tuple[GenerationManifest, tuple[AnalyticsLandingRow, ...]]:
        field = (
            "snapshot.partition_heads[].generation_manifest_locator"
            if active_partition is not None else "lineage.generation_manifest_locator"
        )
        gm = _load_p1(self.store, locator, GenerationManifest, field_name=field, require_signed=self.require_signed)
        if active_partition is not None and gm.partition_key != active_partition:
            raise ClosedValidationError("dataset_snapshot: head partition_key mismatch")
        rows, digest = _decode_manifest_parquet_objects(
            gm, store=self.store, parquet_codec=self.parquet_codec, decode_cache=self._decoded_parquet,
        )
        if digest != gm.logical_rows_digest or len(rows) != gm.row_count:
            raise ClosedValidationError("generation_manifest: logical_rows_digest or row_count mismatch")
        return gm, rows

    def load_rows(
        self, locator: ArtifactLocator, *, expected_tenant_ref: str | None = None,
    ) -> tuple[VerifiedSnapshot, tuple[AnalyticsLandingRow, ...]]:
        """Decode only the active partition heads and return their rows in canonical order."""
        entry = self.snapshot(locator, expected_tenant_ref=expected_tenant_ref)
        all_rows: list[AnalyticsLandingRow] = []
        for head in entry.snapshot.partition_heads:
            _, rows = self._load_generation(head.generation_manifest_locator, active_partition=head.partition_key)
            all_rows.extend(rows)
        sorted_rows, _ = compute_logical_rows_digest(all_rows)
        return entry, sorted_rows

    def load_lineage(self, locator: ArtifactLocator) -> SnapshotLineage:
        """Follow every active head back to genesis, checking partition, parent sequence and cycles."""
        snapshot = self.snapshot(locator).snapshot
        gen_by_key: dict[bytes, GenerationManifest] = {}
        active_keys: set[bytes] = set()
        decoded_by_ref: dict[str, tuple[AnalyticsLandingRow, ...]] = {}
        for head in snapshot.partition_heads:
            cur_loc: ArtifactLocator | None = head.generation_manifest_locator
            seq, seen = head.head_sequence_number, set()
            active_keys.add(canonicalize_jcs(head.generation_manifest_locator.to_dict()))
            while cur_loc is not None:
                g_key = canonicalize_jcs(cur_loc.to_dict())
                if g_key in seen:
                    raise ClosedValidationError("report_execution: cycle in GenerationManifest lineage")
                seen.add(g_key)
                gm = gen_by_key.get(g_key)
                if gm is None:
                    gm, rows = self._load_generation(cur_loc)
                    gen_by_key[g_key] = gm
                    decoded_by_ref[cur_loc.object_ref] = rows
                if gm.partition_key != head.partition_key or (seq == 1) != (gm.parent_generation_manifest_locator is None):
                    raise ClosedValidationError("report_execution: lineage GenerationManifest sequence/parent mismatch")
                cur_loc, seq = gm.parent_generation_manifest_locator, seq - 1
        return SnapshotLineage(MappingProxyType(gen_by_key), frozenset(active_keys), MappingProxyType(decoded_by_ref))


def load_verified_snapshot_rows(
    snapshot_locator: ArtifactLocator,
    *,
    store: CellObjectStorePort,
    parquet_codec: ParquetLandingCodecPort,
    signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True,
) -> tuple[DatasetSnapshot, tuple[AnalyticsLandingRow, ...]]:
    """Verify `DatasetSnapshot`, `migration_run_context/v1`, active `GenerationManifest`s, and Parquet v1 rows."""
    reader = VerifiedSnapshotReader(
        store=store, parquet_codec=parquet_codec, signature_verifier=signature_verifier, require_signed=require_signed,
    )
    entry, rows = reader.load_rows(snapshot_locator)
    return entry.snapshot, rows


__all__ = [
    "ReadOnlyArtifactStore",
    "SnapshotLineage",
    "VerifiedSnapshot",
    "VerifiedSnapshotReader",
    "load_verified_snapshot_rows",
]
