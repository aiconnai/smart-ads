"""Post-restore runtime invariant verification and drill reporting (NON-PRODUCTION)."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError
from tools.runtime_ops.table_digest import (
    RestoreVerificationError,
    RuntimeOpsError,
    SchemaInventoryDigest,
    validate_schema_inventory,
    verify_inventory_parity,
)

# ADR-0002 §9: minimum runtime inventories each ratified drill must prove. Extra kinds are accepted.
_REQUIRED_RUNTIMES: Final[dict[str, frozenset[str]]] = {
    "R-01": frozenset({"d4", "catalog", "provider"}),
    "R-02": frozenset({"catalog", "provider"}),
    "R-03": frozenset({"d4", "catalog", "provider"}),
    "R-04": frozenset({"provider"}),
    "R-05": frozenset({"d4", "catalog"}),
    "R-06": frozenset({"catalog"}),
    "R-07": frozenset({"d4", "catalog", "provider"}),
    "F-01": frozenset({"provider"}),
    "F-02": frozenset({"catalog"}),
    "F-03": frozenset({"d4"}),
}
ALLOWED_DRILL_IDS: Final[frozenset[str]] = frozenset(_REQUIRED_RUNTIMES)
MAX_RPO_SECONDS: Final[int] = 300
MAX_RTO_MS: Final[int] = 1_800_000
_DRILL_STATUSES: Final[frozenset[str]] = frozenset({"passed", "failed"})


@dataclass(frozen=True, slots=True)
class RestoreDrillReport:
    """Verified evidence record for one ratified PostgreSQL restore, exit, or failure drill.

    The drill ID, status and RTO/RPO bounds hold for every instance, however it is constructed.
    """

    drill_id: str
    source_system_id: str
    target_system_id: str
    rto_ms: int
    source_inventories: tuple[SchemaInventoryDigest, ...]
    target_inventories: tuple[SchemaInventoryDigest, ...]
    d4_verified: bool
    catalog_verified: bool
    provider_verified: bool
    rpo_seconds: int | None = None
    status: str = "passed"

    def __post_init__(self) -> None:
        _validate_sla(self.drill_id, rto_ms=self.rto_ms, rpo_seconds=self.rpo_seconds, status=self.status)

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
            "rpo_seconds": self.rpo_seconds,
            "status": self.status,
        }

    def canonical_json(self) -> bytes:
        return canonicalize_jcs(self.to_dict())


def _call_redacted(action: Callable[[], Any], error_msg: str) -> Any:
    try:
        return action()
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact driver, OS, and connection details
        raise RuntimeOpsError(error_msg) from None


def _reject_str_sequence(seq: Any, label: str) -> None:
    if isinstance(seq, (str, bytes, bytearray)):
        raise ClosedValidationError(f"runtime_ops: {label} must be a sequence")


def verify_d4_post_restore(
    runtime: Any,
    *,
    expected_head_locator: dict[str, Any],
    expected_floor_epoch: int,
    expected_floor_head_digest: str | None,
) -> None:
    """Verify D4 restored head, floor, and coherent observation match expected values."""
    if type(expected_floor_epoch) is not int or expected_floor_epoch < 0:
        raise ClosedValidationError("runtime_ops.d4: expected_floor_epoch must be non-negative int")
    pins = getattr(runtime, "pins", None) if runtime else None
    if (
        not runtime
        or pins is None
        or not callable(getattr(runtime, "read_head", None))
        or not callable(getattr(runtime, "read_checkpoint", None))
        or not callable(getattr(runtime, "observe_coherent_state_and_clock", None))
    ):
        raise RestoreVerificationError("runtime_ops.d4: runtime missing pins")
    head = _call_redacted(lambda: runtime.read_head(pins.head_register), "runtime_ops.d4: storage_unavailable")
    _, floor = _call_redacted(
        lambda: runtime.read_checkpoint(pins.checkpoint_register), "runtime_ops.d4: storage_unavailable",
    )
    snap = _call_redacted(runtime.observe_coherent_state_and_clock, "runtime_ops.d4: storage_unavailable")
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
    if type(expected_head_digest) is not str or not expected_head_digest:
        raise ClosedValidationError("runtime_ops.catalog: expected_head_digest must be non-empty str")
    if type(expected_head_epoch) is not int or expected_head_epoch < 0:
        raise ClosedValidationError("runtime_ops.catalog: expected_head_epoch must be non-negative int")
    _reject_str_sequence(published_cut_ids, "published_cut_ids")
    if (
        not service
        or not callable(getattr(service, "verify_ledger", None))
        or not callable(getattr(service, "reconcile", None))
        or not callable(getattr(service, "observe_publication", None))
    ):
        raise RestoreVerificationError("runtime_ops.catalog: service not installed")
    cut_count = int(_call_redacted(service.verify_ledger, "runtime_ops.catalog: storage_unavailable"))
    report = _call_redacted(service.reconcile, "runtime_ops.catalog: storage_unavailable")
    if getattr(report, "status", None) != "clean":
        raise RestoreVerificationError("runtime_ops.catalog: restored ledger is not clean")
    if getattr(report, "committed_cuts", None) != cut_count:
        raise RestoreVerificationError("runtime_ops.catalog: reconciled cut count mismatch")
    if report.head_digest != expected_head_digest or report.head_epoch != expected_head_epoch:
        raise RestoreVerificationError("runtime_ops.catalog: restored head mismatch")
    for cut_id in published_cut_ids:
        if type(cut_id) is not str or not cut_id:
            raise ClosedValidationError("runtime_ops.catalog: invalid published cut_id")
        pub = _call_redacted(
            lambda cid=cut_id: service.observe_publication(cut_id=cid), "runtime_ops.catalog: storage_unavailable",
        )
        state = getattr(pub, "state", None)
        state_val = getattr(state, "value", state)
        if state_val != "published_verified" or getattr(pub, "snapshot_locator", None) is None:
            raise RestoreVerificationError("runtime_ops.catalog: published snapshot failed cross-check")
    return cut_count


def _check_provider_row(ledger: Any, loc: Any, expected_state: str, seen_keys: set[Any]) -> None:
    row = _call_redacted(lambda: ledger.get(loc), "runtime_ops.provider: storage_unavailable")
    if row is None or getattr(row, "state", None) != expected_state:
        raise RestoreVerificationError(f"runtime_ops.provider: restored {expected_state} row missing or mismatched")
    key = getattr(row, "key", None)
    if key in seen_keys:
        raise ClosedValidationError("runtime_ops.provider: duplicate expected locator")
    seen_keys.add(key)
    reason = getattr(row, "in_doubt_reason", None)
    if expected_state == "in_doubt":
        if type(reason) is not str or not reason.strip():
            raise RestoreVerificationError("runtime_ops.provider: in_doubt row missing reason")
    elif reason is not None:
        raise RestoreVerificationError(f"runtime_ops.provider: {expected_state} row has unexpected in_doubt_reason")
    consumption = _call_redacted(lambda: ledger.get_consumption(key), "runtime_ops.provider: storage_unavailable")
    if expected_state == "consumed" and consumption is None:
        raise RestoreVerificationError("runtime_ops.provider: restored consumed row missing consumption record")
    if expected_state != "consumed" and consumption is not None:
        raise RestoreVerificationError(f"runtime_ops.provider: orphan consumption record on {expected_state} row")


def verify_provider_post_restore(
    ledger: Any,
    *,
    expected_consumed: Sequence[Any] = (),
    expected_in_doubt: Sequence[Any] = (),
    expected_reserved: Sequence[Any] = (),
) -> dict[str, int]:
    """Verify restored provider reservation rows and append-only consumption chains."""
    if not ledger or not callable(getattr(ledger, "get", None)) or not callable(getattr(ledger, "get_consumption", None)):
        raise RestoreVerificationError("runtime_ops.provider: invalid ledger")
    groups = (("consumed", expected_consumed), ("in_doubt", expected_in_doubt), ("reserved", expected_reserved))
    for state, seq in groups:
        _reject_str_sequence(seq, f"expected_{state}")
    seen_keys: set[Any] = set()
    for state, seq in groups:
        for loc in seq:
            _check_provider_row(ledger, loc, state, seen_keys)
    return {"consumed": len(expected_consumed), "in_doubt": len(expected_in_doubt), "reserved": len(expected_reserved)}


def _validate_system_id(value: Any) -> str:
    if type(value) is not str or not value or value != value.strip() or any(ch.isspace() for ch in value):
        raise ClosedValidationError("runtime_ops: system_identifier required")
    return value


def _validate_drill_inventories(
    drill_id: str,
    source_inventories: Sequence[SchemaInventoryDigest],
    target_inventories: Sequence[SchemaInventoryDigest],
    *,
    flags: dict[str, bool],
) -> tuple[tuple[SchemaInventoryDigest, ...], tuple[SchemaInventoryDigest, ...]]:
    _reject_str_sequence(source_inventories, "source_inventories")
    _reject_str_sequence(target_inventories, "target_inventories")
    src = tuple(source_inventories)
    tgt = tuple(target_inventories)
    if not src or len(src) != len(tgt):
        raise RestoreVerificationError("runtime_ops: source and target inventory count mismatch")
    kind_set: set[str] = set()
    for s_inv, t_inv in zip(src, tgt):
        checked = validate_schema_inventory(s_inv)
        verify_inventory_parity(checked, t_inv, allow_schema_rename=False)
        if checked.runtime_kind in kind_set:
            raise RestoreVerificationError("runtime_ops: duplicate runtime_kind in inventories")
        kind_set.add(checked.runtime_kind)
    required = _REQUIRED_RUNTIMES[drill_id]
    if not (required <= kind_set):
        raise RestoreVerificationError("runtime_ops: missing required runtime inventories")
    for rk, verified in flags.items():
        if (rk in required or rk in kind_set) and not verified:
            raise RestoreVerificationError("runtime_ops: runtime verification flag must be True")
        if verified and rk not in kind_set:
            raise RestoreVerificationError("runtime_ops: verification flag True without matching inventory")
    return src, tgt


def _validate_sla(drill_id: Any, *, rto_ms: Any, rpo_seconds: Any, status: Any) -> None:
    """Enforce a ratified drill ID and the D4 bounds (RTO <= 30 min, RPO <= 5 min) on every passed drill."""
    if type(drill_id) is not str or drill_id not in ALLOWED_DRILL_IDS:
        raise ClosedValidationError("runtime_ops: unsupported drill_id")
    if type(rto_ms) is not int or not (0 <= rto_ms <= MAX_JCS_SAFE_INT):
        raise ClosedValidationError("runtime_ops: invalid rto_ms")
    if rpo_seconds is not None and (type(rpo_seconds) is not int or not (0 <= rpo_seconds <= MAX_JCS_SAFE_INT)):
        raise ClosedValidationError("runtime_ops: invalid rpo_seconds")
    if type(status) is not str or status not in _DRILL_STATUSES:
        raise ClosedValidationError("runtime_ops: invalid drill status")
    if status != "passed":
        return
    if rto_ms > MAX_RTO_MS:
        raise RestoreVerificationError("runtime_ops: rto_ms exceeds ratified RTO bound")
    if drill_id == "R-03" and rpo_seconds is None:
        raise RestoreVerificationError("runtime_ops: R-03 requires a measured rpo_seconds")
    if rpo_seconds is not None and rpo_seconds > MAX_RPO_SECONDS:
        raise RestoreVerificationError("runtime_ops: rpo_seconds exceeds ratified RPO bound")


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
    rpo_seconds: int | None = None,
    status: str = "passed",
) -> RestoreDrillReport:
    """Validate parity and ratified bounds, then build an immutable ``RestoreDrillReport``.

    ``status="failed"`` records a drill that missed its RTO/RPO; it relaxes only those bounds, never parity.
    """
    _validate_sla(drill_id, rto_ms=rto_ms, rpo_seconds=rpo_seconds, status=status)
    src_id = _validate_system_id(source_system_id)
    tgt_id = _validate_system_id(target_system_id)
    if drill_id == "R-07" and src_id == tgt_id:
        raise RestoreVerificationError("runtime_ops: R-07 requires distinct PostgreSQL instances")
    if type(d4_verified) is not bool or type(catalog_verified) is not bool or type(provider_verified) is not bool:
        raise ClosedValidationError("runtime_ops: boolean verification flags required")
    flags = {"d4": d4_verified, "catalog": catalog_verified, "provider": provider_verified}
    src, tgt = _validate_drill_inventories(drill_id, source_inventories, target_inventories, flags=flags)
    return RestoreDrillReport(
        drill_id=drill_id,
        source_system_id=src_id,
        target_system_id=tgt_id,
        rto_ms=rto_ms,
        source_inventories=src,
        target_inventories=tgt,
        d4_verified=d4_verified,
        catalog_verified=catalog_verified,
        provider_verified=provider_verified,
        rpo_seconds=rpo_seconds,
        status=status,
    )


__all__ = [
    "ALLOWED_DRILL_IDS",
    "MAX_RPO_SECONDS",
    "MAX_RTO_MS",
    "RestoreDrillReport",
    "build_restore_drill_report",
    "verify_catalog_post_restore",
    "verify_d4_post_restore",
    "verify_provider_post_restore",
]
