"""Remote-store signed campaign world helper for atomic swap, server, and PG 18 tests."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from smart_ads.application import GlobalDatasetCatalogService
from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.application.collection import execute_admitted_call
from smart_ads.application.curation_pipeline import publish_dataset_snapshot
from smart_ads.contracts import ArtifactLocator, canonicalize_jcs
from smart_ads.domain import DatasetSnapshot
from smart_ads.ports import (
    CellObjectStorePort,
    ExternalIOCounters,
    ProviderObservationBatch,
)
from smart_ads.transports.mcp import (
    McpReadHandlerPort,
    McpRuntimeContext,
    McpWireOutcome,
    handle_mcp_request_bytes,
)
from tests._campaign_provider import (
    SpyInventoryPort,
    SpyProviderPort,
    full_campaign_observations,
    ok_transport_outcome,
    retrieval_context,
)
from tests._signed_read import (
    CAMPAIGN_CAPABILITY,
    METRICS,
    PINNA_SCOPE,
    ReadTimeline,
    SignedReadWorld,
    mcp_context,
)

METHOD = "smart_ads.queries.get_campaign_performance_v1"
DAY = "2026-11-10"
QUERY_CLOCK = "2026-11-11T03:10:00Z"


@dataclass(frozen=True)
class PublishedEpoch:
    epoch: int
    snapshot: DatasetSnapshot
    snapshot_locator: ArtifactLocator
    inventory_locator: ArtifactLocator
    generation_locator: ArtifactLocator
    clicks_value: str


RESOURCE_REF = "resource:" + "a" * 52


class RemoteSignedCampaignWorld(SignedReadWorld):
    """Signed campaign world whose artifacts live strictly on an injected ``CellObjectStorePort``."""

    def __init__(self, store: CellObjectStorePort) -> None:
        super().__init__(scope=PINNA_SCOPE, store=store)
        self.catalog_svc = GlobalDatasetCatalogService(
            self.store, self.epoch0_loc, parquet_codec=self.codec, require_signed=True
        )

    def publish_epoch(
        self,
        *,
        clicks: str,
        previous: PublishedEpoch | None = None,
    ) -> PublishedEpoch:
        idx = 1 if previous is None else previous.epoch + 1
        ts_offset = idx + 1
        timeline = ReadTimeline(
            admitted=f"2026-11-11T03:{ts_offset:02d}:01Z",
            reserved=f"2026-11-11T03:{ts_offset:02d}:02Z",
            retrieved=f"2026-11-11T03:{ts_offset:02d}:03.000000Z",
            executed=f"2026-11-11T03:{ts_offset:02d}:04Z",
            consumed=f"2026-11-11T03:{ts_offset:02d}:05Z",
            verified=f"2026-11-11T03:{ts_offset:02d}:06Z",
            curated=f"2026-11-11T03:{ts_offset:02d}:07Z",
            generated=f"2026-11-11T03:{ts_offset:02d}:08Z",
        )
        read = self._reserve_read(DAY, f"ep{idx}", (RESOURCE_REF,), timeline=timeline)
        batch = ProviderObservationBatch(
            observed_capabilities=(CAMPAIGN_CAPABILITY,),
            retrieval_context=retrieval_context(timeline.retrieved),
            transport_outcome=ok_transport_outcome(),
            resource_observations=tuple(
                full_campaign_observations(
                    RESOURCE_REF,
                    metric_date=DAY,
                    clicks=clicks,
                    impressions="200",
                    spend_minor="5000",
                )
                for _ in (0,)
            ),
            normalized_errors=(),
            io_counters=ExternalIOCounters(provider_rpc_calls=1),
        )
        outcome = execute_admitted_call(
            bundle=AdmittedCollectionBundle(read.admission, read.admission_locator, self.registry, self.driver_contract),
            call_side="operational",
            reservation_locator=read.reservation_locator,
            provider_port=SpyProviderPort(batch),
            inventory_port=SpyInventoryPort(read.inventory),
            signer_port=None,
        )
        evidence_loc = self._record_read(
            read,
            outcome.result,
            outcome.result.normalized_fact_set_digest or ("sha256:" + "a" * 64),
        )
        head_loc, _ = self.catalog_svc.current_head()
        manifest, gen_loc, _ = self._materialize_gen(
            f"ep{idx}",
            "genesis" if previous is None else "incremental",
            DAY,
            evidence_loc,
            head_loc,
            previous.snapshot_locator if previous else None,
            previous.snapshot.catalog_cut_receipt_locator if previous else None,
            (previous.generation_locator,) if previous else (),
            previous.generation_locator if previous else None,
            timeline=timeline,
        )
        cut_id, draft_snap = self._commit_signed_cut(self.catalog_svc, manifest, gen_loc)
        snap, snap_loc = publish_dataset_snapshot(
            snapshot_id=draft_snap.snapshot_id,
            cut_receipt_locator=draft_snap.catalog_cut_receipt_locator,
            created_at=draft_snap.created_at,
            store=self.store,
            integrity=draft_snap.integrity,
        )
        return PublishedEpoch(idx, snap, snap_loc, read.inventory_locator, gen_loc, clicks)


def build_mcp_query_wire() -> bytes:
    tenant_ref, binding_ref, resource_scope_ref = PINNA_SCOPE.key
    params = {
        "tenant_ref": tenant_ref,
        "binding_ref": binding_ref,
        "resource_scope_ref": resource_scope_ref,
        "date_range": {"start_date": DAY, "end_date": DAY},
        "metric_refs": list(METRICS),
    }
    return canonicalize_jcs({"jsonrpc": "2.0", "id": 1, "method": METHOD, "params": params})


def default_runtime_context() -> McpRuntimeContext:
    tenant_ref, binding_ref, resource_scope_ref = PINNA_SCOPE.key
    return mcp_context(
        METHOD,
        front_ref=PINNA_SCOPE.front_ref,
        profile_ref=PINNA_SCOPE.profile_ref,
        tenant_ref=tenant_ref,
        binding_ref=binding_ref,
        resource_scope_ref=resource_scope_ref,
        clock_lower_utc=QUERY_CLOCK,
        clock_upper_utc="2026-11-11T03:10:02Z",
        issued_at_utc="2026-11-11T03:08:00Z",
        valid_until_utc="2026-11-11T03:20:00Z",
    )


def query_via_handler(reader: McpReadHandlerPort) -> McpWireOutcome:
    return handle_mcp_request_bytes(build_mcp_query_wire(), default_runtime_context(), handler=reader)


def extract_epoch_bundle(payload: dict[str, Any]) -> tuple[str, str, dict[str, str]]:
    """Return ``(snapshot_digest, snapshot_object_ref, metric_values_by_semantic_ref)`` for torn-read checks."""
    res = payload["result"]
    snap_dig = str(res["dataset_snapshot_digest"])
    snap_ref = str(res["dataset_snapshot_locator"]["object_ref"])
    metrics = {str(r["fact_key"]["metric_semantic_ref"]): str(r["raw_numeric_value"]) for r in res["rows"]}
    return snap_dig, snap_ref, metrics


def extract_clicks(payload: dict[str, Any]) -> str:
    _, _, metrics = extract_epoch_bundle(payload)
    if "metric:clicks_v1" not in metrics:
        raise KeyError("metric:clicks_v1 missing")
    return metrics["metric:clicks_v1"]
