"""Typed, digest-verified rows of the reservation ledger (ADR-0001 §12.4). NON-PRODUCTION."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any

from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectProof, ExecutionReceipt, verify_four_record_effect_proof,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros
from tools.provider_runtime.ports import LedgerIntegrityError, LedgerTransitionError


def sha256_prefixed(data: bytes) -> str:
    """Return the ``sha256:``-prefixed digest of ``data``."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


@dataclass(frozen=True, slots=True)
class ReservationKey:
    """Primary key ``(authorization_receipt_digest, single_use_nonce)``."""

    authorization_digest: str
    nonce: str


@dataclass(frozen=True, slots=True)
class ReservationFacts:
    """Facts pinned at reservation time and compared again at the second check."""

    authority_epoch: int
    authority_digest: str
    selection_digest: str
    fingerprint_digest: str
    clock_lower_us: int
    clock_now_us: int


@dataclass(frozen=True, slots=True)
class ReservationRow:
    """Hydrated, digest-verified ledger row."""

    key: ReservationKey
    reservation_locator: ArtifactLocator
    record: AuthorizationReservationRecord
    authorization: AuthorizationReceipt
    state: str
    phase: int
    in_doubt_reason: str | None
    failure_code: str | None
    facts: ReservationFacts
    dispatch_now_us: int | None
    dispatch_lower_us: int | None


@dataclass(frozen=True, slots=True)
class StoredConsumption:
    """Append-only execution + consumption envelopes (canonical bytes) for one reservation."""

    execution_json: bytes
    consumption_json: bytes
    execution_digest: str
    consumption_digest: str


def hydrate_row(row: tuple[Any, ...]) -> ReservationRow:
    """Parse one ledger row and fail closed unless every stored digest and locator verifies."""
    rec_bytes, auth_bytes = bytes(row[3]), bytes(row[4])
    if sha256_prefixed(rec_bytes) != row[2]:
        raise LedgerIntegrityError("reservation_ledger: reservation bytes do not verify")
    try:
        record = AuthorizationReservationRecord.from_dict(json.loads(rec_bytes))
        authorization = AuthorizationReceipt.from_dict(json.loads(auth_bytes))
    except (ValueError, TypeError, KeyError):
        raise LedgerIntegrityError("reservation_ledger: stored envelope does not parse") from None
    auth_loc = authorization.locator()
    if (
        sha256_prefixed(auth_bytes) != row[0]
        or auth_loc.content_digest != row[0]
        or record.authorization_locator != auth_loc
        or record.single_use_nonce != row[1]
        or authorization.single_use_nonce != row[1]
        or record.locator().content_digest != row[2]
    ):
        raise LedgerIntegrityError("reservation_ledger: stored row is inconsistent")
    facts = ReservationFacts(row[10], row[11], row[12], row[13], row[14], row[15])
    return ReservationRow(
        key=ReservationKey(row[0], row[1]),
        reservation_locator=record.locator(),
        record=record,
        authorization=authorization,
        state=row[5],
        phase=row[6],
        in_doubt_reason=row[7],
        failure_code=row[8],
        facts=facts,
        dispatch_now_us=row[16],
        dispatch_lower_us=row[17],
    )


def verify_records(row: ReservationRow, ex: bytes, co: bytes) -> AuthorizationConsumptionRecord:
    """Verify the stored execution/consumption bytes against their reservation; return the consumption."""
    try:
        execution = ExecutionReceipt.from_dict(json.loads(ex))
        consumption = AuthorizationConsumptionRecord.from_dict(json.loads(co))
        if canonicalize_jcs(execution.to_dict()) != ex or canonicalize_jcs(consumption.to_dict()) != co:
            raise ValueError("noncanonical")
        executed_us = parse_timestamp_utc_micros(execution.executed_at_utc, allow_whole_seconds=True)
        if row.dispatch_now_us is not None and executed_us < row.dispatch_now_us:
            raise ValueError("execution precedes dispatch")
        auth = row.authorization
        projection = EffectProof(
            effect_proof_id="ledger-chain-check", migration_run_context_locator=auth.migration_run_context_locator,
            action=auth.action, dag_slot=auth.dag_slot, authorization_locator=auth.locator(),
            reservation_locator=row.reservation_locator, execution_locator=execution.locator(),
            consumption_locator=consumption.locator(), action_result_locator=execution.action_result_locator,
            verified_at_utc=consumption.consumed_at_utc,
        )
        verify_four_record_effect_proof(
            effect_proof=projection, authorization=auth, reservation=row.record, execution=execution,
            consumption=consumption, expected_action=auth.action, expected_dag_slot=auth.dag_slot,
            expected_result_type="smart_ads/collection_result/v1",
        )
    except (ValueError, TypeError, KeyError, ClosedValidationError):
        raise LedgerTransitionError("invalid_consumption_chain") from None
    return consumption


__all__ = [
    "ReservationFacts",
    "ReservationKey",
    "ReservationRow",
    "StoredConsumption",
    "hydrate_row",
    "sha256_prefixed",
    "verify_records",
]
