"""NON-PRODUCTION restore and fault drill orchestration, effect_authorized: false."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import asdict, dataclass, replace
import hashlib
import os
import re
import sys
import time
from typing import Any

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs
from tools.runtime_host._host_config import load_factory
from tools.runtime_ops.external_anchor import (
    ExternalAnchorError, ExternalAnchorPort, ExternalAnchorRecord, ExternalAnchorVerifierPort,
    InMemoryExternalAnchorStore, verify_restored_against_external_anchor,
)
from tools.runtime_ops.restore_verify import (
    build_restore_drill_report, verify_catalog_post_restore, verify_d4_post_restore, verify_provider_post_restore,
)
from tools.runtime_ops.table_digest import (
    SchemaInventoryDigest, compute_schema_inventory, validate_schema_inventory, verify_inventory_parity,
)

RTO_LIMIT_MS = 30 * 60 * 1000
RPO_LIMIT_MS = 5 * 60 * 1000
DRILL_IDS = tuple(f"R-{i:02d}" for i in range(1, 8)) + ("F-01", "F-02", "F-03")
_RESTORES = frozenset({"R-01", "R-06", "R-07"})
_SCENARIO_OBSERVATIONS = {
    "R-02": {"non_migration_writes": (0,), "schema_differences": (0,)},
    "R-04": {"lost_nonce_dispatch": ("blocked",), "reconciliation_signatures": ("required",),
             "incomplete_export_activation": ("blocked",)},
    "F-01": {"session": ("interrupted",), "reservation": ("in_doubt",),
             "dispatch_count": (1,), "retry": ("blocked",)},
    "F-02": {"commit_ack": ("interrupted",), "publication": ("committed", "ambiguous_pending"),
             "partial_writes": (0,)},
    "F-03": {"changed_objects": (1,), "readback": ("rejected",)},
}


class DrillError(ValueError):
    """Redacted drill plan, evidence, or timing failure."""


@dataclass(frozen=True, slots=True)
class DatabaseSnapshot:
    system_id: str
    database_name: str
    inventories: tuple[SchemaInventoryDigest, ...]


def capture_database_snapshot(connect: Callable[[], Any], schemas: Mapping[str, str]) -> DatabaseSnapshot:
    """Capture identity from each connection used for a quiesced schema inventory."""
    identity: tuple[str, str] | None = None

    def checked_connect() -> Any:
        nonlocal identity
        conn = connect()
        try:
            if conn.autocommit is not True:
                raise ValueError
            with closing(conn.cursor()) as cur:
                cur.execute(
                    "SELECT system_identifier::text, pg_catalog.current_database() "
                    "FROM pg_catalog.pg_control_system()"
                )
                system_id, database = cur.fetchone()
            observed = _system_id(system_id), _database_name(database)
            if identity is not None and identity != observed:
                raise ValueError
            identity = observed
            return conn
        except Exception:
            conn.close()
            raise

    try:
        inventories = tuple(
            compute_schema_inventory(checked_connect, runtime_kind=kind, schema_name=schema)
            for kind, schema in schemas.items()
        )
        if identity is not None:
            snapshot = DatabaseSnapshot(*identity, inventories)
            _inventories(snapshot)
            return snapshot
    except Exception:
        pass
    raise DrillError("drill: database snapshot unavailable")


@dataclass(frozen=True, slots=True)
class D4RestoreCheck:
    runtime: Any
    head_locator: dict[str, Any]
    floor_epoch: int
    floor_head_digest: str | None


@dataclass(frozen=True, slots=True)
class CatalogRestoreCheck:
    service: Any
    head_digest: str
    head_epoch: int
    published_cut_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProviderRestoreCheck:
    ledger: Any
    consumed: tuple[Any, ...] = ()
    in_doubt: tuple[Any, ...] = ()
    reserved: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class RestoredRuntimes:
    catalog: CatalogRestoreCheck
    d4: D4RestoreCheck | None = None
    provider: ProviderRestoreCheck | None = None


@dataclass(frozen=True, slots=True)
class RestorePlan:
    capture_source: Callable[[], DatabaseSnapshot]
    restore: Callable[[], None]
    capture_target: Callable[[], DatabaseSnapshot]
    read_runtime_checks: Callable[[], RestoredRuntimes]


@dataclass(frozen=True, slots=True)
class PitrSnapshot:
    """Quiesced inventory and timestamp of its committed recovery marker."""

    committed_at_ms: int
    inventories: tuple[SchemaInventoryDigest, ...]


@dataclass(frozen=True, slots=True)
class NeonPitrPlan:
    capture_before: Callable[[], PitrSnapshot]
    commit_after_target: Callable[[], None]
    capture_after: Callable[[], PitrSnapshot]
    source_interrupted_at_ms: Callable[[], int]
    restore_isolated_at_ms: Callable[[int], None]
    capture_restored: Callable[[], PitrSnapshot]


@dataclass(frozen=True, slots=True)
class ScenarioPlan:
    exercise: Callable[[], None]
    observe: Mapping[str, Callable[[], int | str]]


@dataclass(frozen=True, slots=True)
class AnchorRestoreObservation:
    catalog_head_epoch: int
    catalog_head_digest: str
    d4_floor_epoch: int
    d4_floor_head_digest: str | None
    ledger_event_seq: int | None = None
    ledger_event_digest: str | None = None
    catalog_anchor_epoch_digest: str | None = None
    d4_anchor_floor_verified: bool = False
    ledger_event_anchor_seq_digest: str | None = None


@dataclass(frozen=True, slots=True)
class AnchorRegressionPlan:
    anchors: ExternalAnchorPort
    verifier: ExternalAnchorVerifierPort
    capture_current: Callable[[], AnchorRestoreObservation]
    restore_older: Callable[[], None]
    capture_restored: Callable[[], AnchorRestoreObservation]


DrillPlan = RestorePlan | NeonPitrPlan | AnchorRegressionPlan | ScenarioPlan


def _inventories(snapshot: DatabaseSnapshot | PitrSnapshot) -> tuple[SchemaInventoryDigest, ...]:
    inventories = tuple(validate_schema_inventory(inv) for inv in snapshot.inventories)
    if not inventories or len({inv.runtime_kind for inv in inventories}) != len(inventories):
        raise DrillError("drill: invalid runtime inventories")
    return tuple(sorted(inventories, key=lambda inv: inv.runtime_kind))


def _parity(source: tuple[SchemaInventoryDigest, ...], target: tuple[SchemaInventoryDigest, ...]) -> None:
    for src, tgt in zip(source, target, strict=True):
        verify_inventory_parity(src, tgt)


def _redacted(inv: SchemaInventoryDigest) -> SchemaInventoryDigest:
    alias = "schema_" + hashlib.sha256(inv.schema_name.encode("ascii")).hexdigest()[:48]
    return replace(inv, schema_name=alias, tables=tuple(replace(t, schema_name=alias) for t in inv.tables))


def _system_id(value: str) -> str:
    if type(value) is not str or not re.fullmatch(r"[1-9][0-9]{0,19}", value) or int(value) >= 2**64:
        raise DrillError("drill: invalid PostgreSQL system identifier")
    return value


def _database_name(value: str) -> str:
    if type(value) is not str or not value or "\x00" in value or len(value.encode("utf-8")) > 63:
        raise DrillError("drill: invalid PostgreSQL database name")
    return value


def _verify_runtimes(checks: RestoredRuntimes) -> None:
    catalog = checks.catalog
    if not catalog.published_cut_ids:
        raise DrillError("drill: a published catalog cut is required")
    verify_catalog_post_restore(
        catalog.service, expected_head_digest=catalog.head_digest,
        expected_head_epoch=catalog.head_epoch, published_cut_ids=catalog.published_cut_ids,
    )
    if checks.d4 is not None:
        d4 = checks.d4
        verify_d4_post_restore(
            d4.runtime, expected_head_locator=d4.head_locator,
            expected_floor_epoch=d4.floor_epoch, expected_floor_head_digest=d4.floor_head_digest,
        )
    if checks.provider is not None:
        provider = checks.provider
        if not (provider.consumed or provider.in_doubt or provider.reserved):
            raise DrillError("drill: a provider reservation is required")
        verify_provider_post_restore(
            provider.ledger, expected_consumed=provider.consumed,
            expected_in_doubt=provider.in_doubt, expected_reserved=provider.reserved,
        )


def _restore_evidence(drill_id: str, plan: RestorePlan, elapsed: Callable[[], int]) -> dict[str, Any]:
    before = plan.capture_source()
    src = _inventories(before)
    src_id = _system_id(before.system_id)
    src_db = _database_name(before.database_name)
    plan.restore()
    after = plan.capture_target()
    tgt = _inventories(after)
    tgt_id = _system_id(after.system_id)
    tgt_db = _database_name(after.database_name)
    if (src_id, src_db) == (tgt_id, tgt_db):
        raise DrillError("drill: restore target equals source")
    _parity(src, tgt)
    checks = plan.read_runtime_checks()
    _verify_runtimes(checks)
    report = build_restore_drill_report(
        drill_id=drill_id, source_system_id=src_id, target_system_id=tgt_id, rto_ms=elapsed(),
        source_inventories=tuple(map(_redacted, src)), target_inventories=tuple(map(_redacted, tgt)),
        catalog_verified=True, d4_verified=checks.d4 is not None, provider_verified=checks.provider is not None,
    )
    return {
        **report.to_dict(),
        "source_database_digest": "sha256:" + hashlib.sha256(src_db.encode()).hexdigest(),
        "target_database_digest": "sha256:" + hashlib.sha256(tgt_db.encode()).hexdigest(),
    }


def _timestamp(value: int) -> int:
    if type(value) is not int or not 0 < value <= MAX_JCS_SAFE_INT:
        raise DrillError("drill: invalid PITR marker timestamp")
    return value


def _pitr_evidence(plan: NeonPitrPlan, elapsed: Callable[[], int]) -> dict[str, Any]:
    before = plan.capture_before()
    target = _timestamp(before.committed_at_ms)
    source_inventories = _inventories(before)
    plan.commit_after_target()
    after = plan.capture_after()
    after_inventories = _inventories(after)
    interruption = _timestamp(plan.source_interrupted_at_ms())
    if not target < _timestamp(after.committed_at_ms) <= interruption:
        raise DrillError("drill: invalid PITR source timeline")
    if (
        [(i.runtime_kind, i.schema_name) for i in source_inventories]
        != [(i.runtime_kind, i.schema_name) for i in after_inventories]
        or after_inventories == source_inventories
    ):
        raise DrillError("drill: post-target commit did not change the verified inventory")
    plan.restore_isolated_at_ms(target)
    restored = plan.capture_restored()
    restored_inventories = _inventories(restored)
    _parity(source_inventories, restored_inventories)
    recovered = _timestamp(restored.committed_at_ms)
    if recovered != target or not 0 <= interruption - recovered <= RPO_LIMIT_MS:
        raise DrillError("drill: PITR target or RPO failed verification")
    return {
        "drill_id": "R-03", "rto_ms": elapsed(), "rpo_ms": interruption - recovered,
        "restore_target_utc_ms": target,
        "before_inventories": [_redacted(inv).to_dict() for inv in source_inventories],
        "after_inventories": [_redacted(inv).to_dict() for inv in after_inventories],
        "restored_inventories": [_redacted(inv).to_dict() for inv in restored_inventories],
    }


def _scenario_evidence(drill_id: str, plan: ScenarioPlan, elapsed: Callable[[], int]) -> dict[str, Any]:
    probes = dict(plan.observe)
    expected = _SCENARIO_OBSERVATIONS[drill_id]
    if set(probes) != set(expected) or not all(callable(probe) for probe in probes.values()):
        raise DrillError("drill: required verification probes missing")
    plan.exercise()
    observed = {name: probes[name]() for name in expected}
    for name, permitted in expected.items():
        if type(observed[name]) is not type(permitted[0]) or observed[name] not in permitted:
            raise DrillError("drill: verification failed")
    return {"drill_id": drill_id, "rto_ms": elapsed(), "observations": observed}


def _anchor_evidence(plan: AnchorRegressionPlan, elapsed: Callable[[], int]) -> dict[str, Any]:
    anchor = plan.anchors.latest_anchor()
    if type(anchor) is not ExternalAnchorRecord:
        raise DrillError("drill: external anchor required")
    pinned = InMemoryExternalAnchorStore()
    pinned.publish_anchor(anchor)
    verify_restored_against_external_anchor(
        anchor_port=pinned, verifier=plan.verifier, **asdict(plan.capture_current()),
    )
    plan.restore_older()
    restored = plan.capture_restored()
    if restored.catalog_head_epoch >= anchor.catalog_head_epoch:
        raise DrillError("drill: restore did not exercise catalog regression")
    try:
        verify_restored_against_external_anchor(
            anchor_port=pinned, verifier=plan.verifier, **asdict(restored),
        )
    except ExternalAnchorError as exc:
        if str(exc) == "runtime_ops.anchor: catalog head regressed behind external anchor":
            return {
                "drill_id": "R-05", "rto_ms": elapsed(),
                "checks": {"current_anchor_verified": True, "older_catalog_head_rejected": True},
            }
    raise DrillError("drill: catalog regression was not rejected")


def run_drill(
    drill_id: str, plan: DrillPlan, *, monotonic_ns: Callable[[], int] = time.monotonic_ns,
) -> bytes:
    """Execute one plan and emit canonical evidence with the ADR timing limits enforced."""
    try:
        start = monotonic_ns()

        def elapsed() -> int:
            diff = monotonic_ns() - start
            if type(diff) is not int or not 0 <= diff <= RTO_LIMIT_MS * 1_000_000:
                raise DrillError("drill: RTO failed verification")
            return (diff + 999_999) // 1_000_000

        if drill_id in _RESTORES and type(plan) is RestorePlan:
            report = _restore_evidence(drill_id, plan, elapsed)
        elif drill_id == "R-03" and type(plan) is NeonPitrPlan:
            report = _pitr_evidence(plan, elapsed)
        elif drill_id == "R-05" and type(plan) is AnchorRegressionPlan:
            report = _anchor_evidence(plan, elapsed)
        elif drill_id in _SCENARIO_OBSERVATIONS and type(plan) is ScenarioPlan:
            report = _scenario_evidence(drill_id, plan, elapsed)
        else:
            raise DrillError("drill: unsupported drill plan")
        return canonicalize_jcs({**report, "effect_authorized": False, "status": "passed"})
    except Exception:
        pass
    raise DrillError("drill: execution or verification failed")


def main(
    argv: list[str] | None = None, *, plan_factory: Callable[[str], DrillPlan] | None = None,
) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args in (["--help"], ["-h"]):
        print("Usage: python -m tools.runtime_host.drill_runner DRILL_ID [--factory module:callable]")
        print("Drills " + " ".join(DRILL_IDS))
        return 0
    drill_id = args[0] if args and args[0] in DRILL_IDS else None
    try:
        if drill_id is None or not (len(args) == 1 or (len(args) == 3 and args[1] == "--factory")):
            raise ValueError
        spec = args[2] if len(args) == 3 else os.environ.get("SMART_ADS_DRILL_FACTORY", "")
        factory = plan_factory or load_factory(spec)
        report = run_drill(drill_id, factory(drill_id))
    except Exception:
        error = {"drill_id": drill_id, "effect_authorized": False, "status": "failed", "error": "drill_failed"}
        sys.stdout.buffer.write(canonicalize_jcs(error) + b"\n")
        return 2
    sys.stdout.buffer.write(report + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
