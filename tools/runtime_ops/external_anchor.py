"""External monotonic anchor port and post-restore regression verifier (ADR-0002 §§3.7, 9 R-05). NON-PRODUCTION."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any, Final, Protocol, runtime_checkable

from smart_ads.contracts.jcs import MAX_JCS_SAFE_INT, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, validate_envelope_timestamp_utc, validate_sha256_prefixed
from tools.runtime_ops.table_digest import RestoreVerificationError, RuntimeOpsError

_ANCHOR_SCHEMA: Final[str] = "smart_ads/runtime_ops/external_anchor/v1"


class ExternalAnchorError(RestoreVerificationError):
    """Restored state violates or regresses behind a verified external monotonic anchor."""


def _validate_non_empty_id(value: Any, *, field_name: str) -> str:
    if type(value) is not str or not value or value != value.strip() or any(ch.isspace() for ch in value):
        raise ClosedValidationError(f"runtime_ops.anchor: invalid {field_name}")
    return value


def _validate_non_neg_int(value: Any, *, field_name: str, minimum: int = 0) -> int:
    if type(value) is not int or not (minimum <= value <= MAX_JCS_SAFE_INT):
        raise ClosedValidationError(f"runtime_ops.anchor: invalid {field_name}")
    return value


def _validate_redacted_ts(value: Any, *, field_name: str) -> str:
    try:
        return validate_envelope_timestamp_utc(value, field_name=field_name)
    except ClosedValidationError:
        raise ClosedValidationError(f"runtime_ops.anchor: invalid {field_name}") from None


@dataclass(frozen=True, slots=True)
class ExternalAnchorRecord:
    """Monotonic external anchor binding catalog head, D4 floor, and ledger event chain."""

    anchor_id: str
    anchor_seq: int
    catalog_head_epoch: int
    catalog_head_digest: str
    d4_floor_epoch: int
    d4_floor_head_digest: str | None
    ledger_event_seq: int
    ledger_event_digest: str | None
    anchored_at_utc: str
    signature_digest: str

    def __post_init__(self) -> None:
        _validate_non_empty_id(self.anchor_id, field_name="anchor_id")
        _validate_non_neg_int(self.anchor_seq, field_name="anchor_seq", minimum=1)
        _validate_non_neg_int(self.catalog_head_epoch, field_name="catalog_head_epoch")
        validate_sha256_prefixed(self.catalog_head_digest, field_name="anchor.catalog_head_digest")
        d4_epoch = _validate_non_neg_int(self.d4_floor_epoch, field_name="d4_floor_epoch")
        if (d4_epoch == 0) != (self.d4_floor_head_digest is None):
            raise ClosedValidationError("runtime_ops.anchor: d4_floor_head_digest required iff d4_floor_epoch > 0")
        if self.d4_floor_head_digest is not None:
            validate_sha256_prefixed(self.d4_floor_head_digest, field_name="anchor.d4_floor_head_digest")
        ev_seq = _validate_non_neg_int(self.ledger_event_seq, field_name="ledger_event_seq")
        if (ev_seq == 0) != (self.ledger_event_digest is None):
            raise ClosedValidationError("runtime_ops.anchor: ledger_event_digest iff ledger_event_seq > 0")
        if self.ledger_event_digest is not None:
            validate_sha256_prefixed(self.ledger_event_digest, field_name="anchor.ledger_event_digest")
        _validate_redacted_ts(self.anchored_at_utc, field_name="anchor.anchored_at_utc")
        validate_sha256_prefixed(self.signature_digest, field_name="anchor.signature_digest")

    def to_dict(self) -> dict[str, Any]:
        return {
            "$schema": _ANCHOR_SCHEMA,
            "anchor_id": self.anchor_id,
            "anchor_seq": self.anchor_seq,
            "catalog_head_epoch": self.catalog_head_epoch,
            "catalog_head_digest": self.catalog_head_digest,
            "d4_floor_epoch": self.d4_floor_epoch,
            "d4_floor_head_digest": self.d4_floor_head_digest,
            "ledger_event_seq": self.ledger_event_seq,
            "ledger_event_digest": self.ledger_event_digest,
            "anchored_at_utc": self.anchored_at_utc,
            "signature_digest": self.signature_digest,
        }

    def canonical_json(self) -> bytes:
        return canonicalize_jcs(self.to_dict())

    def digest(self) -> str:
        return "sha256:" + hashlib.sha256(self.canonical_json()).hexdigest()


@runtime_checkable
class ExternalAnchorVerifierPort(Protocol):
    """Cryptographically verifies an ``ExternalAnchorRecord``."""

    def verify_anchor(self, anchor: ExternalAnchorRecord) -> bool: ...


@runtime_checkable
class ExternalAnchorPort(Protocol):
    """Durable external monotonic anchor store (out-of-band from the DB)."""

    def publish_anchor(self, anchor: ExternalAnchorRecord) -> None: ...

    def latest_anchor(self) -> ExternalAnchorRecord | None: ...


class InMemoryExternalAnchorStore:
    """NON-PRODUCTION reference external anchor store enforcing strict monotonicity; single thread per instance."""

    def __init__(self) -> None:
        self._records: list[ExternalAnchorRecord] = []

    def publish_anchor(self, anchor: ExternalAnchorRecord) -> None:
        if not isinstance(anchor, ExternalAnchorRecord):
            raise ClosedValidationError("runtime_ops.anchor: ExternalAnchorRecord required")
        if self._records:
            prev = self._records[-1]
            if anchor.anchor_seq <= prev.anchor_seq:
                raise ExternalAnchorError("runtime_ops.anchor: anchor_seq must advance strictly")
            _check_pair(
                anchor.catalog_head_epoch, anchor.catalog_head_digest,
                prev.catalog_head_epoch, prev.catalog_head_digest, label="catalog",
            )
            _check_pair(
                anchor.d4_floor_epoch, anchor.d4_floor_head_digest,
                prev.d4_floor_epoch, prev.d4_floor_head_digest, label="d4",
            )
            _check_pair(
                anchor.ledger_event_seq, anchor.ledger_event_digest,
                prev.ledger_event_seq, prev.ledger_event_digest, label="ledger_event",
            )
        self._records.append(anchor)

    def latest_anchor(self) -> ExternalAnchorRecord | None:
        return self._records[-1] if self._records else None


def _check_pair(
    new_pos: int, new_digest: str | None, old_pos: int, old_digest: str | None, *, label: str,
) -> None:
    if new_pos < old_pos:
        raise ExternalAnchorError(f"runtime_ops.anchor: {label} regressed below prior anchor")
    if new_pos == old_pos and new_digest != old_digest:
        raise ExternalAnchorError(f"runtime_ops.anchor: {label} same-epoch fork vs prior anchor")


def _fetch_verified_anchor(
    anchor_port: ExternalAnchorPort, verifier: ExternalAnchorVerifierPort,
) -> ExternalAnchorRecord:
    if not isinstance(anchor_port, ExternalAnchorPort):
        raise ExternalAnchorError("runtime_ops.anchor: anchor port not installed")
    if not isinstance(verifier, ExternalAnchorVerifierPort):
        raise ExternalAnchorError("runtime_ops.anchor: verifier port not installed")
    try:
        anchor = anchor_port.latest_anchor()
    except (ClosedValidationError, RuntimeOpsError):
        raise
    except Exception:  # noqa: BLE001 - redact store/network errors
        raise RuntimeOpsError("runtime_ops.anchor: storage_unavailable") from None
    if not isinstance(anchor, ExternalAnchorRecord):
        raise ExternalAnchorError("runtime_ops.anchor: missing external anchor")
    try:
        ok = verifier.verify_anchor(anchor) is True
    except Exception:  # noqa: BLE001 - redact verifier errors
        ok = False
    if not ok:
        raise ExternalAnchorError("runtime_ops.anchor: external anchor signature invalid")
    return anchor


def _validate_restored_anchor_inputs(
    catalog_head_epoch: int,
    catalog_head_digest: str,
    d4_floor_epoch: int,
    d4_floor_head_digest: str | None,
    ledger_event_seq: int | None,
    ledger_event_digest: str | None,
    catalog_anchor_epoch_digest: str | None,
    d4_anchor_floor_verified: bool,
    ledger_event_anchor_seq_digest: str | None,
) -> tuple[int, int]:
    cat_epoch = _validate_non_neg_int(catalog_head_epoch, field_name="catalog_head_epoch")
    validate_sha256_prefixed(catalog_head_digest, field_name="catalog_head_digest")
    d4_epoch = _validate_non_neg_int(d4_floor_epoch, field_name="d4_floor_epoch")
    if (d4_epoch == 0) != (d4_floor_head_digest is None):
        raise ClosedValidationError("runtime_ops.anchor: d4_floor_head_digest required iff d4_floor_epoch > 0")
    if d4_floor_head_digest is not None:
        validate_sha256_prefixed(d4_floor_head_digest, field_name="d4_floor_head_digest")
    if ledger_event_seq is not None:
        ev_seq = _validate_non_neg_int(ledger_event_seq, field_name="ledger_event_seq")
        if (ev_seq == 0) != (ledger_event_digest is None):
            raise ClosedValidationError("runtime_ops.anchor: ledger_event_digest iff ledger_event_seq > 0")
    elif ledger_event_digest is not None:
        raise ClosedValidationError("runtime_ops.anchor: ledger_event_seq required with ledger_event_digest")
    if ledger_event_digest is not None:
        validate_sha256_prefixed(ledger_event_digest, field_name="ledger_event_digest")
    if catalog_anchor_epoch_digest is not None:
        validate_sha256_prefixed(catalog_anchor_epoch_digest, field_name="catalog_anchor_epoch_digest")
    if type(d4_anchor_floor_verified) is not bool:
        raise ClosedValidationError("runtime_ops.anchor: d4_anchor_floor_verified must be bool")
    if ledger_event_anchor_seq_digest is not None:
        validate_sha256_prefixed(ledger_event_anchor_seq_digest, field_name="ledger_event_anchor_seq_digest")
    return cat_epoch, d4_epoch


def verify_restored_against_external_anchor(
    *,
    anchor_port: ExternalAnchorPort,
    verifier: ExternalAnchorVerifierPort,
    catalog_head_epoch: int,
    catalog_head_digest: str,
    d4_floor_epoch: int,
    d4_floor_head_digest: str | None,
    ledger_event_seq: int | None = None,
    ledger_event_digest: str | None = None,
    catalog_anchor_epoch_digest: str | None = None,
    d4_anchor_floor_verified: bool = False,
    ledger_event_anchor_seq_digest: str | None = None,
) -> ExternalAnchorRecord:
    """Verify restored catalog, D4 floor, and event chain match or descend cleanly from anchor (R-05)."""
    cat_epoch, d4_epoch = _validate_restored_anchor_inputs(
        catalog_head_epoch, catalog_head_digest, d4_floor_epoch, d4_floor_head_digest,
        ledger_event_seq, ledger_event_digest,
        catalog_anchor_epoch_digest, d4_anchor_floor_verified, ledger_event_anchor_seq_digest,
    )
    anchor = _fetch_verified_anchor(anchor_port, verifier)
    if cat_epoch < anchor.catalog_head_epoch or (
        cat_epoch == anchor.catalog_head_epoch and catalog_head_digest != anchor.catalog_head_digest
    ):
        raise ExternalAnchorError("runtime_ops.anchor: catalog head regressed behind external anchor")
    if cat_epoch > anchor.catalog_head_epoch and catalog_anchor_epoch_digest != anchor.catalog_head_digest:
        raise ExternalAnchorError("runtime_ops.anchor: catalog ahead of anchor without matching ancestor digest")
    if d4_epoch < anchor.d4_floor_epoch or (
        d4_epoch == anchor.d4_floor_epoch and d4_floor_head_digest != anchor.d4_floor_head_digest
    ):
        raise ExternalAnchorError("runtime_ops.anchor: d4 floor regressed behind external anchor")
    if d4_epoch > anchor.d4_floor_epoch and not d4_anchor_floor_verified:
        raise ExternalAnchorError("runtime_ops.anchor: d4 ahead of anchor without verified floor lineage")
    if anchor.ledger_event_seq > 0:
        if ledger_event_seq is None or ledger_event_seq < anchor.ledger_event_seq or (
            ledger_event_seq == anchor.ledger_event_seq and ledger_event_digest != anchor.ledger_event_digest
        ):
            raise ExternalAnchorError("runtime_ops.anchor: ledger_event regressed behind external anchor")
        if ledger_event_seq > anchor.ledger_event_seq and ledger_event_anchor_seq_digest != anchor.ledger_event_digest:
            raise ExternalAnchorError("runtime_ops.anchor: ledger_event ahead of anchor without matching ancestor digest")
    return anchor


__all__ = [
    "ExternalAnchorError",
    "ExternalAnchorPort",
    "ExternalAnchorRecord",
    "ExternalAnchorVerifierPort",
    "InMemoryExternalAnchorStore",
    "verify_restored_against_external_anchor",
]
