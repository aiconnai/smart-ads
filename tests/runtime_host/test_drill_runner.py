from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from smart_ads.contracts.jcs import canonicalize_jcs, loads_strict_json
from tests.runtime_host.test_tigris_store import AnchorVerifier, _anchor
from tests.runtime_ops.test_table_digest_unit import _make_inventory
from tools.runtime_host import drill_runner
from tools.runtime_host.drill_runner import (
    AnchorRegressionPlan, AnchorRestoreObservation, CatalogRestoreCheck, D4RestoreCheck, DatabaseSnapshot,
    DrillError, NeonPitrPlan, PitrSnapshot, ProviderRestoreCheck, RestorePlan, RestoredRuntimes,
    ScenarioPlan, capture_database_snapshot, main, run_drill,
)
from tools.runtime_ops.external_anchor import InMemoryExternalAnchorStore

_SECRET = "synth_do_not_print_schema"
_CATALOG = _make_inventory("catalog", _SECRET)
_D4 = _make_inventory("d4", "d4")
_PROVIDER = _make_inventory("provider", "provider")
_CATALOG_HEAD = "sha256:" + "a" * 64


def _restore_plan(drill_id: str):
    calls = []
    inventories = (_CATALOG,) if drill_id == "R-06" else (_CATALOG, _D4, _PROVIDER)
    src = DatabaseSnapshot("100", "source-private-db", inventories)
    dst = DatabaseSnapshot("200", "target-private-db", inventories)
    floor = SimpleNamespace(epoch=0, head_digest=None)
    locator = {"synthetic": "unprinted"}
    catalog = SimpleNamespace(
        verify_ledger=lambda: 1,
        reconcile=lambda: SimpleNamespace(status="clean", committed_cuts=1, head_digest=_CATALOG_HEAD, head_epoch=1),
        observe_publication=lambda *, cut_id: SimpleNamespace(state="published_verified", snapshot_locator=locator),
    )
    d4 = SimpleNamespace(
        pins=SimpleNamespace(head_register="head", checkpoint_register="checkpoint"),
        read_head=lambda _: locator,
        read_checkpoint=lambda _: (None, floor),
        observe_coherent_state_and_clock=lambda: {"key_state_head_locator": locator, "floor": floor},
    )
    provider = SimpleNamespace(
        get=lambda _: SimpleNamespace(state="reserved", key=("fixture", "provider"), in_doubt_reason=None),
        get_consumption=lambda _: None,
    )
    check = CatalogRestoreCheck(catalog, _CATALOG_HEAD, 1, ("cut:fixture",))
    both = RestoredRuntimes(check, D4RestoreCheck(d4, locator, 0, None), ProviderRestoreCheck(provider, reserved=("fixture",)))
    plan = RestorePlan(
        lambda: src, lambda: calls.append("restore"), lambda: dst,
        lambda: RestoredRuntimes(check) if drill_id == "R-06" else both,
    )
    return calls, plan


@pytest.mark.parametrize("drill_id", ["R-01", "R-06", "R-07"])
def test_restore_drills_use_native_report_and_runtime_verifiers(drill_id: str) -> None:
    calls, plan = _restore_plan(drill_id)
    ticks = iter([1, 1_750_000_001])
    raw = run_drill(drill_id, plan, monotonic_ns=lambda: next(ticks))
    doc = loads_strict_json(raw)
    assert calls == ["restore"]
    assert raw == canonicalize_jcs(doc)
    assert _SECRET.encode() not in raw
    assert doc["rto_ms"] == 1750 and doc["effect_authorized"] is False
    assert doc["source_system_id"] == "100" and doc["target_system_id"] == "200"
    assert doc["source_database_digest"] != doc["target_database_digest"]
    assert b"private-db" not in raw
    assert doc["d4_verified"] is (drill_id != "R-06")
    assert doc["catalog_verified"] is True
    assert doc["provider_verified"] is (drill_id != "R-06")
    assert doc["source_inventories"] == doc["target_inventories"]


@pytest.mark.parametrize("drill_id", ["R-01", "R-06", "R-07"])
def test_restore_target_must_differ_from_source(drill_id: str) -> None:
    _, plan = _restore_plan(drill_id)
    with pytest.raises(DrillError):
        run_drill(drill_id, replace(plan, capture_target=plan.capture_source))
    same_cluster = replace(plan.capture_target(), system_id=plan.capture_source().system_id)
    if drill_id == "R-07":
        with pytest.raises(DrillError):
            run_drill(drill_id, replace(plan, capture_target=lambda: same_cluster))
    else:
        assert loads_strict_json(run_drill(drill_id, replace(plan, capture_target=lambda: same_cluster)))["status"] == "passed"


def test_database_snapshot_reads_identity_from_each_inventory_connection(monkeypatch) -> None:
    statements = []
    closed = []

    def connect_for(rows):
        values = iter(rows)

        def connect():
            row = next(values)
            cursor = SimpleNamespace(execute=statements.append, fetchone=lambda: row, close=lambda: None)
            return SimpleNamespace(autocommit=True, cursor=lambda: cursor, close=lambda: closed.append(row))

        return connect

    def inventory(connect, *, runtime_kind, schema_name):
        conn = connect()
        conn.close()
        return _make_inventory(runtime_kind, schema_name)

    monkeypatch.setattr(drill_runner, "compute_schema_inventory", inventory)
    schemas = {"catalog": "catalog", "provider": "provider"}
    identity = ("100", "source")
    snap = capture_database_snapshot(connect_for([identity, identity]), schemas)
    assert snap == DatabaseSnapshot("100", "source", (_make_inventory("catalog", "catalog"), _PROVIDER))
    assert all("pg_catalog.pg_control_system()" in query and "pg_catalog.current_database()" in query for query in statements)
    with pytest.raises(DrillError):
        capture_database_snapshot(connect_for([identity, ("100", "other")]), schemas)
    assert closed[-1] == ("100", "other")


def _pitr():
    flow = []
    before = PitrSnapshot(1_000_000, (_CATALOG,))
    table = _CATALOG.tables[0]
    changed = _make_inventory("catalog", _SECRET, overrides={table.table_name: (3, "sha256:" + "b" * 64)})
    after = PitrSnapshot(1_060_000, (changed,))
    plan = NeonPitrPlan(
        lambda: before, lambda: flow.append("post-target commit"), lambda: after,
        lambda: 1_200_000, lambda target: flow.append(target), lambda: before,
    )
    return flow, plan


def test_neon_pitr_proves_point_in_time_and_reports_loss_interval() -> None:
    flow, plan = _pitr()
    raw = run_drill("R-03", plan)
    doc = loads_strict_json(raw)
    assert flow == ["post-target commit", 1_000_000]
    assert doc["restore_target_utc_ms"] == 1_000_000
    assert doc["after_inventories"] != doc["restored_inventories"] == doc["before_inventories"]
    assert doc["rpo_ms"] == 200_000 and doc["effect_authorized"] is False
    assert _SECRET.encode() not in raw


@pytest.mark.parametrize("defect", ["rpo", "rto", "restored-current", "unchanged-source", "same-cluster"])
def test_drills_fail_closed_on_wrong_snapshot_timing_or_system_identity(defect: str) -> None:
    _, plan = _pitr()
    drill_id = "R-03"
    ticks = iter([0, 1])
    if defect == "rpo":
        plan = replace(plan, source_interrupted_at_ms=lambda: 1_300_001)
    elif defect == "rto":
        ticks = iter([0, 1_800_000_000_001])
    elif defect == "restored-current":
        plan = replace(plan, capture_restored=plan.capture_after)
    elif defect == "unchanged-source":
        plan = replace(plan, capture_after=lambda: PitrSnapshot(1_060_000, (_CATALOG,)))
    else:
        drill_id = "R-07"
        _, restore = _restore_plan(drill_id)
        plan = replace(restore, capture_target=restore.capture_source)
    with pytest.raises(DrillError, match="^drill: execution or verification failed$"):
        run_drill(drill_id, plan, monotonic_ns=lambda: next(ticks))


@pytest.mark.parametrize(("drill", "probes"), [
    ("R-02", {"non_migration_writes": 0, "schema_differences": 0}),
    ("R-04", {"lost_nonce_dispatch": "blocked", "reconciliation_signatures": "required",
              "incomplete_export_activation": "blocked"}),
    ("F-01", {"session": "interrupted", "reservation": "in_doubt", "dispatch_count": 1, "retry": "blocked"}),
    ("F-02", {"commit_ack": "interrupted", "publication": "ambiguous_pending", "partial_writes": 0}),
    ("F-03", {"changed_objects": 1, "readback": "rejected"}),
])
def test_fault_and_scenario_drills_exercise_then_measure_required_probes(drill, probes) -> None:
    exercised = []
    def observe(value):
        assert exercised
        return value

    plan = ScenarioPlan(lambda: exercised.append(True), {name: lambda v=v: observe(v) for name, v in probes.items()})
    doc = loads_strict_json(run_drill(drill, plan))
    assert doc["observations"] == probes
    exercises = len(exercised)
    with pytest.raises(DrillError):
        run_drill(drill, replace(plan, observe={}))
    assert len(exercised) == exercises
    with pytest.raises(DrillError):
        run_drill(drill, replace(plan, observe={name: lambda: True for name in probes}))


def test_anchor_drill_requires_a_verified_current_baseline_and_rejects_an_older_catalog() -> None:
    anchors = InMemoryExternalAnchorStore()
    anchors.publish_anchor(_anchor(1, 3, events=2))
    current = AnchorRestoreObservation(3, _CATALOG_HEAD, 0, None, 2, "sha256:" + "c" * 64)
    restores = []
    plan = AnchorRegressionPlan(
        anchors, AnchorVerifier(), lambda: current, lambda: restores.append(True),
        lambda: replace(current, catalog_head_epoch=2),
    )
    evidence = loads_strict_json(run_drill("R-05", plan))
    assert evidence["checks"] == {"current_anchor_verified": True, "older_catalog_head_rejected": True}
    assert restores == [True]
    with pytest.raises(DrillError):
        run_drill("R-05", replace(plan, capture_restored=lambda: current))
    with pytest.raises(DrillError):
        run_drill("R-05", replace(plan, capture_current=lambda: replace(current, ledger_event_seq=None)))
    assert restores == [True, True]


def test_cli_returns_redacted_json_on_bad_factory_and_unknown_drill(capsys) -> None:
    def bad_factory(_drill):
        raise RuntimeError("postgresql://demo:fake-password@db.example/catalog?token=demo")

    assert main(["R-03"], plan_factory=bad_factory) == 2
    assert capsys.readouterr().out == '{"drill_id":"R-03","effect_authorized":false,"error":"drill_failed","status":"failed"}\n'
    assert main(["secret-input"], plan_factory=bad_factory) == 2
    assert capsys.readouterr().out == '{"drill_id":null,"effect_authorized":false,"error":"drill_failed","status":"failed"}\n'
    _, plan = _pitr()
    assert main(["R-03"], plan_factory=lambda _drill: plan) == 0
    assert loads_strict_json(capsys.readouterr().out)["status"] == "passed"
