"""Campaign D-1, from an admitted synthetic collection to a verified JSON-RPC response."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from threading import Event
from unittest.mock import Mock

import pytest

from smart_ads.adapters.storage import FilesystemCellObjectStore
from smart_ads.contracts import ArtifactLocator, ClosedValidationError, loads_strict_json
from tests._signed_read import METRICS, PINNA_SCOPE, CampaignScope
from tests.integration._campaign import DAY, QUERY_CLOCK, Campaign, CampaignWorld, Scenario, query
from tools.catalog_runtime import LedgerError


PINNA = Scenario(PINNA_SCOPE, (
    Campaign("resource:" + "a" * 52, "12", "1200", "3450"),
    Campaign("resource:" + "b" * 51 + "a", "0", "500", "0"),
))
SECONDARY = Scenario(
    CampaignScope("binding:meta-secondary", "account:ibvi-02", "scope:seasonal", "front:demo", "profile:demo-ops"),
    (
        Campaign("resource:" + "c" * 51 + "a", "3", "80", "275"),
        Campaign("resource:" + "d" * 51 + "a", "42", "1800", "6540"),
        Campaign("resource:" + "e" * 51 + "a", "9", "210", "900"),
    ),
)


def _result(outcome):
    assert outcome.admitted_request is not None
    return loads_strict_json(outcome.wire_bytes)["result"]


def _assert_refresh_order(world, previous, collected, updated=None):
    """Check the persisted chain, including attempts that never reach curation."""
    read = world.store.get_json_artifact
    evidence = read(collected.evidence)

    def artifact(name):
        return read(ArtifactLocator.from_dict(evidence[name]))

    times = [
        read(previous.snapshot.catalog_cut_receipt_locator)["committed_at_utc"],
        artifact("admitted_collection_locator")["admitted_at_utc"],
        artifact("reservation_locator")["reserved_at_utc"],
        artifact("collection_result_locator")["retrieval_context"]["retrieved_at_utc"],
        artifact("execution_locator")["executed_at_utc"],
        artifact("consumption_locator")["consumed_at_utc"],
        artifact("effect_proof_locator")["verified_at_utc"],
    ]
    if updated is not None:
        manifest = read(updated.generation)
        curation = read(ArtifactLocator.from_dict(manifest["curation_execution_locator"]))
        times.extend((
            curation["executed_at_utc"], manifest["created_at_utc"],
            read(updated.snapshot.catalog_cut_receipt_locator)["committed_at_utc"],
        ))
    times.append(QUERY_CLOCK)
    instants = [datetime.fromisoformat(value) for value in times]
    assert all(a < b for a, b in zip(instants, instants[1:])), times


@pytest.mark.parametrize("scenario,campaign,metric,expected", [
    pytest.param(PINNA, PINNA.campaigns[1], "metric:spend_v1", "0", id="pinna"),
    pytest.param(SECONDARY, SECONDARY.campaigns[0], "metric:clicks_v1", "3", id="secondary"),
])
def test_read_signed_publication_after_restart_without_provider_or_store(
    tmp_path, monkeypatch, scenario, campaign, metric, expected,
):
    world = CampaignWorld(tmp_path, scenario)
    cut = world.first_cut()
    existing = set(world.store.iter_object_refs())
    snapshot, loc = cut.publish(world.service)
    assert (snapshot, loc) == (cut.snapshot, cut.snapshot.locator())
    assert set(world.store.iter_object_refs()) - existing == {loc.object_ref}
    before = query(world.reader(loc, cut.inventory), scenario.scope)
    reopened = world.open_service()
    assert reopened.current_head() == world.service.current_head()
    assert reopened.resume_dataset_snapshot(cut_id=cut.cut_id) == (snapshot, loc)
    assert reopened.verify_ledger() == 1
    reader = world.reader(loc, cut.inventory)
    no_reads = Mock(side_effect=AssertionError("unexpected storage I/O"))
    monkeypatch.setattr(FilesystemCellObjectStore, "get_bytes", no_reads)
    after = query(reader, scenario.scope)
    assert after.wire_bytes == before.wire_bytes
    result = _result(after)
    assert result["dataset_snapshot_locator"] == loc.to_dict()
    assert result["dataset_snapshot_digest"] == snapshot.snapshot_digest
    assert (result["tenant_ref"], result["binding_ref"], result["resource_scope_ref"]) == scenario.scope.key
    assert len(result["rows"]) == 3 * len(scenario.campaigns)
    actual = {}
    for row in result["rows"]:
        key = row["fact_key"]
        assert key["metric_date"] == DAY and row["presence_status"] == "observed"
        assert key["binding_ref"] == scenario.scope.binding_ref and key["account_ref"] == scenario.scope.account_ref
        actual[key["resource_ref"], key["metric_semantic_ref"]] = (
            row["raw_numeric_value"], row["unit"], row["currency"],
        )
    assert actual == {
        (c.ref, metric_ref): value
        for c in scenario.campaigns
        for metric_ref, value in (
            (METRICS[0], (c.clicks, "count", None)),
            (METRICS[1], (c.impressions, "count", None)),
            (METRICS[2], (c.spend_minor, "minor_currency", "BRL")),
        )
    }
    filtered = query(reader, scenario.scope, resource_refs=[campaign.ref], metric_refs=[metric])
    only, = _result(filtered)["rows"]
    assert only["fact_key"]["resource_ref"] == campaign.ref
    assert only["fact_key"]["metric_semantic_ref"] == metric
    assert only["raw_numeric_value"] == expected
    empty = _result(query(reader, scenario.scope, metric_refs=["metric:ctr_v1"]))
    assert empty == {**result, "rows": []}
    no_reads.assert_not_called()
    assert len(world.provider.calls) == 1


def test_lost_snapshot_ack_resumes_exact_signed_publication_by_cut_id(tmp_path):
    def lose_ack(point):
        if point == "after_snapshot_put":
            raise OSError("lost acknowledgement")

    world = CampaignWorld(tmp_path, SECONDARY)
    cut = world.first_cut()
    with pytest.raises(LedgerError, match="publication unconfirmed"):
        cut.publish(world.open_service(lose_ack))
    loc = cut.snapshot.locator()
    assert world.store.get_json_artifact(loc) == cut.snapshot.to_dict()
    assert world.ledger.read_publication(cut.cut_id).object_digest == loc.content_digest
    stored = world.store.iter_object_refs()
    reopened = world.open_service()
    assert reopened.resume_dataset_snapshot(cut_id=cut.cut_id) == (cut.snapshot, loc)
    recovered = query(world.reader(loc, cut.inventory), world.scope)
    assert _result(recovered)["dataset_snapshot_locator"] == loc.to_dict()
    snapshot, retried = cut.publish(world.open_service())
    assert (snapshot, retried) == (cut.snapshot, loc)
    assert query(world.reader(retried, cut.inventory), world.scope).wire_bytes == recovered.wire_bytes
    assert world.store.iter_object_refs() == stored
    assert reopened.verify_ledger() == 1
    assert len(world.provider.calls) == 1


@pytest.mark.parametrize("scenario,other", [
    pytest.param(PINNA, SECONDARY, id="pinna"),
    pytest.param(SECONDARY, PINNA, id="secondary"),
])
def test_scope_isolation_before_and_after_admission(tmp_path, scenario, other):
    world = CampaignWorld(tmp_path, scenario)
    cut = world.first_cut()
    _, loc = cut.publish(world.service)
    reader = world.reader(loc, cut.inventory)
    spy = Mock(spec=reader, wraps=reader)
    for denied in (
        query(spy, world.scope, expired=True),
        query(spy, world.scope, binding_ref=other.scope.binding_ref),
        query(spy, world.scope, resource_scope_ref=other.scope.resource_scope_ref),
    ):
        assert denied.rejection is not None and denied.admitted_request is None
        assert denied.rejection.case_id == "missing_or_invalid_ibvi_ads_delegation"
    spy.handle.assert_not_called()
    mixed_refs = sorted([scenario.campaigns[0].ref, other.campaigns[0].ref])
    for outcome in (
        query(reader, other.scope),
        query(reader, world.scope, profile=other.scope.profile_ref),
        query(reader, world.scope, resource_refs=mixed_refs),
        query(world.reader(loc, None), world.scope),
        query(reader, world.scope, date_range={"start_date": "2026-11-11", "end_date": "2026-11-11"}),
    ):
        assert outcome.admitted_request is not None
        assert loads_strict_json(outcome.wire_bytes) == {
            "jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "Internal error"},
        }
    assert len(world.provider.calls) == 1


@pytest.mark.parametrize("case,status", [
    ("missing-campaign", "partial"), ("unknown-spend", "partial"), ("http-503", "failed"),
])
def test_bad_refresh_cannot_write_parquet_or_advance_catalog(tmp_path, case, status):
    world = CampaignWorld(tmp_path, PINNA)
    cut = world.first_cut()
    snapshot, loc = cut.publish(world.service)
    head = world.service.current_head()
    ledger = world.ledger.snapshot(world.cell_ref)
    collected = world.ingest(case)
    assert collected.status == status
    _assert_refresh_order(world, cut, collected)
    before = world.store.iter_object_refs()
    with pytest.raises(ClosedValidationError, match=f"completeness status '{status}'"):
        world.commit(collected, previous=cut)
    assert world.store.iter_object_refs() == before
    assert world.ledger.snapshot(world.cell_ref) == ledger
    reopened = world.open_service()
    assert reopened.current_head() == head
    assert reopened.resume_dataset_snapshot(cut_id=cut.cut_id) == (snapshot, loc)
    result = _result(query(world.reader(loc, cut.inventory), world.scope))
    assert result["dataset_snapshot_digest"] == snapshot.snapshot_digest
    assert len(world.provider.calls) == 2


def test_reader_stays_pinned_across_concurrent_refresh(tmp_path, monkeypatch):
    world = CampaignWorld(tmp_path, PINNA)
    cut = world.first_cut()
    snapshot, loc = cut.publish(world.service)
    old_reader = world.reader(loc, cut.inventory)
    pending, resume = Event(), Event()
    fetch = world.provider.fetch_observations

    def pause(call):
        pending.set()
        assert resume.wait(timeout=30)
        return fetch(call)

    monkeypatch.setattr(world.provider, "fetch_observations", pause)
    with ThreadPoolExecutor(max_workers=1) as worker:
        refresh = worker.submit(world.ingest, "refresh")
        try:
            assert pending.wait(timeout=30)
            previous = _result(query(old_reader, world.scope))
            assert previous["dataset_snapshot_digest"] == snapshot.snapshot_digest
            assert world.open_service().current_head()[1].catalog_epoch == 1
        finally:
            resume.set()
        collected = refresh.result(timeout=30)
    assert collected.status == "complete"
    next_cut = world.commit(collected, previous=cut)
    updated, new_loc = next_cut.publish(world.service)
    _assert_refresh_order(world, cut, collected, next_cut)
    assert world.open_service().resume_dataset_snapshot(cut_id=cut.cut_id) == (snapshot, loc)
    assert _result(query(old_reader, world.scope)) == previous
    new_reader = world.reader(new_loc, next_cut.inventory)
    current = _result(query(new_reader, world.scope))
    assert current["dataset_snapshot_digest"] == updated.snapshot_digest != snapshot.snapshot_digest
    assert [row["raw_numeric_value"] for row in current["rows"]
            if row["fact_key"]["resource_ref"] == PINNA.campaigns[0].ref
            and row["fact_key"]["metric_semantic_ref"] == "metric:clicks_v1"] == ["18"]
    assert len(world.provider.calls) == 2
