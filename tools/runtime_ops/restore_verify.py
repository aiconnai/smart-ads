"""Post-restore runtime invariant verification and drill reporting (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from smart_ads.contracts.jcs import canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from tools.runtime_ops.table_digest import (
    RestoreVerificationError,
    SchemaInventoryDigest,
    verify_inventory_parity,
)

ALLOWED_DRILL_IDS: Final[frozenset[str]] = frozenset({"R-01", "R-06", "R-07"})


@dataclass(frozen=True, slots=True)
class RestoreDrillReport:
    """Verified evidence record for one PostgreSQL restore or exit drill."""

    drill_id: str
    source_system_id: str
    target_system_id: str
    rto_ms: int
    source_inventories: tuple[SchemaInventoryDigest, ...]
    target_inventories: tuple[SchemaInventoryDigest, ...]
    d4_verified: bool
    catalog_verified: bool
    provider_verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "drill_id": self.drill_id,
            "source_system_id": self.source_system_id,
            "target_system_id": self.target_system_id,
            "rto_ms": self.rto_ms,
            "source_inventories": [inv.to_dict() for inv in self.source_inventories],
            "target_inventories": [inv.to_dict() for inv in self.target_inventories],
            "d4_verified": self.d4_verified,
            "catalog_verified": self.catalog_verified,
            "provider_verified": self.provider_verified,
        }

    def canonical_json(self) -> bytes:
        return canonicalize_jcs(self.to_dict())


def verify_d4_post_restore(
    runtime: Any,
    *,
    expected_head_locator: dict[str, Any],
    expected_floor_epoch: int,
    expected_floor_head_digest: str | None,
) -> None:
    """Verify D4 restored head, floor, and coherent observation match expected values."""
    pins = getattr(runtime, "pins", None)
    if pins is None:
        raise RestoreVerificationError("runtime_ops.d4: runtime missing pins")
    head = runtime.read_head(pins.head_register)
    _, floor = runtime.read_checkpoint(pins.checkpoint_register)
    snap = runtime.observe_coherent_state_and_clock()
    if head != expected_head_locator:
        raise RestoreVerificationError("runtime_ops.d4: restored head mismatch")
    if floor.epoch != expected_floor_epoch or floor.head_digest != expected_floor_head_digest:
        raise RestoreVerificationError("runtime_ops.d4: restored floor mismatch")
    if snap.get("key_state_head_locator") != expected_head_locator or snap.get("floor") != floor:
        raise RestoreVerificationError("runtime_ops.d4: coherent observation mismatch")


def verify_catalog_post_restore(
    service: Any,
    *,
    expected_head_digest: str,
    expected_head_epoch: int,
    published_cut_ids: Sequence[str] = (),
) -> int:
    """Run ``R-06`` cross-check on a restored catalog ledger and object store."""
    cut_count = int(service.verify_ledger())
    report = service.reconcile()
    if getattr(report, "status", None) != "clean":
        raise RestoreVerificationError("runtime_ops.catalog: restored ledger is not clean")
    if report.head_digest != expected_head_digest or report.head_epoch != expected_head_epoch:
        raise RestoreVerificationError("runtime_ops.catalog: restored head mismatch")
    for cut_id in published_cut_ids:
        pub = service.observe_publication(cut_id=cut_id)
        state = getattr(pub, "state", None)
        state_val = getattr(state, "value", state)
        if state_val != "published_verified" or getattr(pub, "snapshot_locator", None) is None:
            raise RestoreVerificationError("runtime_ops.catalog: published snapshot failed cross-check")
    return cut_count


def verify_provider_post_restore(
    ledger: Any,
    *,
    expected_consumed: Sequence[Any] = (),
    expected_in_doubt: Sequence[Any] = (),
    expected_reserved: Sequence[Any] = (),
) -> dict[str, int]:
    """Verify restored provider reservation rows and append-only consumption chains."""
    for loc in expected_consumed:
        row = ledger.get(loc)
        if row is None or row.state != "consumed" or ledger.get_consumption(row.key) is None:
            raise RestoreVerificationError("runtime_ops.provider: restored consumed row missing or unverified")
    for loc in expected_in_doubt:
        row = ledger.get(loc)
        if row is None or row.state != "in_doubt":
            raise RestoreVerificationError("runtime_ops.provider: restored in_doubt row missing or mismatched")
    for loc in expected_reserved:
        row = ledger.get(loc)
        if row is None or row.state != "reserved":
            raise RestoreVerificationError("runtime_ops.provider: restored reserved row missing or mismatched")
    return {
        "consumed": len(expected_consumed),
        "in_doubt": len(expected_in_doubt),
        "reserved": len(expected_reserved),
    }


def build_restore_drill_report(
    *,
    drill_id: str,
    source_system_id: str,
    target_system_id: str,
    rto_ms: int,
    source_inventories: Sequence[SchemaInventoryDigest],
    target_inventories: Sequence[SchemaInventoryDigest],
    d4_verified: bool,
    catalog_verified: bool,
    provider_verified: bool,
) -> RestoreDrillReport:
    """Validate parity and build an immutable ``RestoreDrillReport``."""
    if drill_id not in ALLOWED_DRILL_IDS:
        raise ClosedValidationError("runtime_ops: unsupported drill_id")
    if type(rto_ms) is not int or rto_ms < 0:
        raise ClosedValidationError("runtime_ops: invalid rto_ms")
    if not source_system_id or not target_system_id:
        raise ClosedValidationError("runtime_ops: system_identifier required")
    if drill_id == "R-07" and source_system_id == target_system_id:
        raise RestoreVerificationError("runtime_ops: R-07 requires distinct PostgreSQL instances")
    if type(d4_verified) is not bool or type(catalog_verified) is not bool or type(provider_verified) is not bool:
        raise ClosedValidationError("runtime_ops: boolean verification flags required")
    src = tuple(source_inventories)
    tgt = tuple(target_inventories)
    if not src or len(src) != len(tgt):
        raise RestoreVerificationError("runtime_ops: source and target inventory count mismatch")
    for s_inv, t_inv in zip(src, tgt):
        verify_inventory_parity(s_inv, t_inv, allow_schema_rename=False)
    return RestoreDrillReport(
        drill_id=drill_id,
        source_system_id=source_system_id,
        target_system_id=target_system_id,
        rto_ms=rto_ms,
        source_inventories=src,
        target_inventories=tgt,
        d4_verified=d4_verified,
        catalog_verified=catalog_verified,
        provider_verified=provider_verified,
    )


__all__ = [
    "ALLOWED_DRILL_IDS",
    "RestoreDrillReport",
    "build_restore_drill_report",
    "verify_catalog_post_restore",
    "verify_d4_post_restore",
    "verify_provider_post_restore",
]
