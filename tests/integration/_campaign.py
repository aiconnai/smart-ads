"""Local Meta D-1 rehearsal. Only the authority chain, clock and provider are synthetic."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from smart_ads.adapters.storage import FilesystemCellObjectStore
from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.application.collection import execute_admitted_call
from smart_ads.application.mcp_read_handler import McpVerifiedReadIndex, VerifiedStoreMcpReadHandler
from smart_ads.contracts import ArtifactLocator, canonicalize_jcs
from smart_ads.domain import DatasetSnapshot
from smart_ads.ports import ExternalIOCounters, ProviderObservationBatch, SanitizedMetricObservation
from smart_ads.transports.mcp import McpReadHandlerPort, McpWireOutcome, handle_mcp_request_bytes
from tests._campaign_provider import (
    SpyInventoryPort, SpyProviderPort, full_campaign_observations, ok_transport_outcome, retrieval_context,
)
from tests._signed_read import (
    CAMPAIGN_CAPABILITY, INITIAL_READ, METRICS, CampaignScope, ReadTimeline, SignedReadWorld, mcp_context,
)
from tools.catalog_runtime import (
    SQLITE_DIALECT, CatalogLedger, DurableCatalogTransactionService, sqlite_connection_factory,
)

METHOD = "smart_ads.queries.get_campaign_performance_v1"
DAY = "2026-11-10"
QUERY_CLOCK = "2026-11-11T03:10:00Z"
FOLLOW_UP = ReadTimeline(
    admitted="2026-11-11T03:07:01Z", reserved="2026-11-11T03:07:02Z",
    retrieved="2026-11-11T03:07:03.000000Z", executed="2026-11-11T03:07:04Z",
    consumed="2026-11-11T03:07:05Z", verified="2026-11-11T03:07:06Z",
    curated="2026-11-11T03:07:07Z", generated="2026-11-11T03:07:08Z",
)


@dataclass(frozen=True)
class Campaign:
    ref: str
    clicks: str
    impressions: str
    spend_minor: str


@dataclass(frozen=True)
class Scenario:
    scope: CampaignScope
    campaigns: tuple[Campaign, ...]


@dataclass(frozen=True)
class Collection:
    status: str
    timeline: ReadTimeline
    evidence: ArtifactLocator
    inventory: ArtifactLocator


@dataclass(frozen=True)
class Cut:
    cut_id: str
    snapshot: DatasetSnapshot
    inventory: ArtifactLocator
    generation: ArtifactLocator

    def publish(self, service: DurableCatalogTransactionService) -> tuple[DatasetSnapshot, ArtifactLocator]:
        return service.publish_dataset_snapshot(
            cut_id=self.cut_id, snapshot_id=self.snapshot.snapshot_id,
            created_at=self.snapshot.created_at, integrity=self.snapshot.integrity,
        )


class CampaignWorld(SignedReadWorld):
    def __init__(self, root: Path, scenario: Scenario):
        self.root = root
        self.scenario = scenario
        super().__init__(scope=scenario.scope, store=FilesystemCellObjectStore(root / "objects"))
        self.ledger = self.open_ledger()
        self.ledger.install_schema()
        self.service = self.open_service()
        self.service.install_genesis()
        self.batch = ProviderObservationBatch(
            observed_capabilities=(CAMPAIGN_CAPABILITY,),
            retrieval_context=retrieval_context(INITIAL_READ.retrieved),
            transport_outcome=ok_transport_outcome(),
            resource_observations=tuple(
                full_campaign_observations(
                    c.ref, metric_date=DAY, clicks=c.clicks, impressions=c.impressions, spend_minor=c.spend_minor,
                ) for c in scenario.campaigns
            ),
            normalized_errors=(), io_counters=ExternalIOCounters(provider_rpc_calls=1),
        )
        self.provider = SpyProviderPort(self.batch)

    def open_ledger(self) -> CatalogLedger:
        return CatalogLedger(sqlite_connection_factory(self.root / "catalog.sqlite"), SQLITE_DIALECT)

    def open_service(
        self, fault_hook: Callable[[str], None] | None = None,
    ) -> DurableCatalogTransactionService:
        return DurableCatalogTransactionService(
            self.open_ledger(), FilesystemCellObjectStore(self.root / "objects"), self.epoch0_loc,
            parquet_codec=self.codec, require_signed=True, fault_hook=fault_hook,
        )

    def ingest(self, case: str) -> Collection:
        refs = tuple(c.ref for c in self.scenario.campaigns)
        timeline = INITIAL_READ if case == "complete" else FOLLOW_UP
        read = self._reserve_read(DAY, case, refs, timeline=timeline)
        first, *rest = self.batch.resource_observations
        batch = replace(self.batch, retrieval_context=retrieval_context(timeline.retrieved))
        if case == "refresh":
            clicks, *other = first.metric_observations
            updated = replace(first, metric_observations=(replace(clicks, raw_numeric_value="18"), *other))
            batch = replace(batch, resource_observations=(updated, *rest))
        elif case == "unknown-spend":
            missing = SanitizedMetricObservation("metric:spend_v1", "missing", None, None, None, None)
            partial = replace(first, metric_observations=(*first.metric_observations[:2], missing))
            batch = replace(batch, resource_observations=(partial, *rest))
        elif case == "missing-campaign":
            batch = replace(batch, resource_observations=batch.resource_observations[:-1])
        elif case == "http-503":
            batch = replace(batch, resource_observations=(), transport_outcome=ok_transport_outcome(http_status=503))
        else:
            assert case == "complete"
        self.provider.batch = batch
        outcome = execute_admitted_call(
            bundle=AdmittedCollectionBundle(read.admission, read.admission_locator, self.registry, self.driver_contract),
            call_side="operational", reservation_locator=read.reservation_locator, provider_port=self.provider,
            inventory_port=SpyInventoryPort(read.inventory), signer_port=None,
        )
        # Even a signed claim with a fabricated digest must not promote an incomplete response.
        evidence = self._record_read(
            read, outcome.result, outcome.result.normalized_fact_set_digest or ("sha256:" + "a" * 64),
        )
        return Collection(outcome.completeness.status, timeline, evidence, read.inventory_locator)

    def commit(self, collected: Collection, previous: Cut | None = None) -> Cut:
        manifest, generation, _ = self._materialize_gen(
            "refresh" if previous else "first", "incremental" if previous else "genesis",
            DAY, collected.evidence, self.service.current_head()[0],
            previous.snapshot.locator() if previous else None,
            previous.snapshot.catalog_cut_receipt_locator if previous else None,
            (previous.generation,) if previous else (), previous.generation if previous else None,
            timeline=collected.timeline,
        )
        cut_id, snapshot = self._commit_signed_cut(self.service, manifest, generation)
        return Cut(cut_id, snapshot, collected.inventory, generation)

    def first_cut(self) -> Cut:
        collected = self.ingest("complete")
        assert collected.status == "complete"
        return self.commit(collected)

    def reader(self, snapshot: ArtifactLocator, inventory: ArtifactLocator | None) -> VerifiedStoreMcpReadHandler:
        index = McpVerifiedReadIndex.build(
            snapshot, self.reg_loc, {self.scope.key: (inventory,)} if inventory else {},
            store=FilesystemCellObjectStore(self.root / "objects", read_only=True),
            parquet_codec=self.codec, signature_verifier=self.verifier, require_signed=True,
        )
        return VerifiedStoreMcpReadHandler(index)


def query(
    reader: McpReadHandlerPort, scope: CampaignScope, *, expired: bool = False,
    profile: str | None = None, **filters: Any,
) -> McpWireOutcome:
    clock = QUERY_CLOCK
    local_date = datetime.fromisoformat(clock).astimezone(ZoneInfo("America/Sao_Paulo")).date()
    day = (local_date - timedelta(days=1)).isoformat()
    tenant_ref, binding_ref, resource_scope_ref = scope.key
    ctx = mcp_context(
        METHOD, front_ref=scope.front_ref, profile_ref=profile or scope.profile_ref,
        tenant_ref=tenant_ref, binding_ref=binding_ref, resource_scope_ref=resource_scope_ref,
        clock_lower_utc=clock, clock_upper_utc="2026-11-11T03:10:02Z",
        issued_at_utc="2026-11-11T03:08:00Z", valid_until_utc=clock if expired else "2026-11-11T03:20:00Z",
    )
    params = {
        "tenant_ref": tenant_ref, "binding_ref": binding_ref, "resource_scope_ref": resource_scope_ref,
        "date_range": {"start_date": day, "end_date": day}, "metric_refs": list(METRICS), **filters,
    }
    wire = canonicalize_jcs({"jsonrpc": "2.0", "id": 1, "method": METHOD, "params": params})
    return handle_mcp_request_bytes(wire, ctx, handler=reader)
