"""Synthetic campaign observations and counting ports for hermetic collection tests."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from smart_ads.contracts import ArtifactLocator, DateRange, RetrievalContext, TransportOutcome
from smart_ads.domain import ExpectedResourceInventory
from smart_ads.ports import (
    AdmittedProviderCall, ProviderObservationBatch, SanitizedMetricObservation, SanitizedResourceObservation,
)


def ok_transport_outcome(**overrides: Any) -> TransportOutcome:
    base: dict[str, Any] = {
        "network_ok": True,
        "http_status": 200,
        "media_and_encoding_valid": True,
        "auth_ok": True,
        "jsonrpc_error": False,
        "payload_schema_valid": True,
        "response_date_mismatch": False,
        "truncated_2mib": False,
        "non_empty_continuation": False,
        "reducer_order_or_count_mismatch": False,
        "duplicate_provider_observation": False,
    }
    base.update(overrides)
    return TransportOutcome(**base)


def retrieval_context(
    retrieved_at_utc: str = "2026-11-11T15:00:05.123456Z",
) -> RetrievalContext:
    return RetrievalContext(
        retrieved_at_utc=retrieved_at_utc,
        source_observation_ref="observation:pipeboard-batch-001",
        adapter_version="pipeboard-adapter-0.1.0",
        semantic_version="phase1-v1",
    )


def full_campaign_observations(
    resource_ref: str,
    *,
    metric_date: str = "2026-11-10",
    clicks: str = "15",
    impressions: str = "1000",
    spend_minor: str = "4590",
) -> SanitizedResourceObservation:
    return SanitizedResourceObservation(
        resource_ref=resource_ref,
        metric_date=metric_date,
        metric_observations=(
            SanitizedMetricObservation(
                metric_semantic_ref="metric:clicks_v1",
                presence_status="observed",
                value_type="int64_count",
                raw_numeric_value=clicks,
                unit="count",
                currency=None,
            ),
            SanitizedMetricObservation(
                metric_semantic_ref="metric:impressions_v1",
                presence_status="observed",
                value_type="int64_count",
                raw_numeric_value=impressions,
                unit="count",
                currency=None,
            ),
            SanitizedMetricObservation(
                metric_semantic_ref="metric:spend_v1",
                presence_status="observed",
                value_type="int64_minor_currency",
                raw_numeric_value=spend_minor,
                unit="minor_currency",
                currency="BRL",
            ),
        ),
    )


@dataclass
class SpyProviderPort:
    batch: ProviderObservationBatch
    calls: list[AdmittedProviderCall] = field(default_factory=list)

    def fetch_observations(
        self, call: AdmittedProviderCall
    ) -> ProviderObservationBatch:
        self.calls.append(call)
        return self.batch


@dataclass
class SpyInventoryPort:
    inventory: ExpectedResourceInventory | None
    calls: int = 0

    def resolve_expected_inventory(
        self,
        *,
        registry_snapshot_locator: ArtifactLocator,
        tenant_ref: str,
        binding_ref: str,
        account_ref: str,
        resource_scope_ref: str,
        date_range: DateRange,
    ) -> ExpectedResourceInventory | None:
        self.calls += 1
        return self.inventory
