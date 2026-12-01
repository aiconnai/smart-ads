"""Real instances of the six Subproject-12 P1 envelopes for descriptor parity tests."""
from __future__ import annotations

from typing import Any

from smart_ads.contracts.activation_reconciliation import (
    ReservationReconciliationRecord,
    SmartAdsLiveReadActivationReceipt,
)
from smart_ads.contracts.fork_adjudication import DecompositionForkAdjudication
from smart_ads.contracts.gate3 import Gate3EvidencePacket, Gate3FreshnessProfile, Gate3SelectionReceipt
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity
from tests.contract import test_activation_reconciliation_contracts as _act
from tests.contract import test_fork_adjudication_contracts as _fork
from tests.contract import test_gate3_contracts as _gate3

S12_P1_TYPES: tuple[type[Any], ...] = (
    Gate3FreshnessProfile,
    Gate3EvidencePacket,
    Gate3SelectionReceipt,
    SmartAdsLiveReadActivationReceipt,
    ReservationReconciliationRecord,
    DecompositionForkAdjudication,
)


def _unsigned() -> dict[str, Any]:
    locator = ArtifactLocator.from_digest(
        "smart_ads/key_authorization_registry/v1", "sha256:" + ("9" * 64)
    )
    return P1Integrity(
        key_id="key:ed25519:" + ("a" * 64), key_registry_snapshot_locator=locator
    ).to_dict()


def s12_instances() -> dict[str, Any]:
    """Build one valid, unsigned-integrity instance per Subproject-12 schema."""
    integrity = {"integrity": _unsigned()}
    parsed = (
        Gate3FreshnessProfile.from_dict({**_gate3._freshness_dict(), **integrity}),
        Gate3EvidencePacket.from_dict({**_gate3._evidence_dict(), **integrity}),
        Gate3SelectionReceipt.from_dict({**_gate3._receipt_dict(), **integrity}),
        SmartAdsLiveReadActivationReceipt.from_dict({**_act._activation_core(), **integrity}),
        ReservationReconciliationRecord.from_dict({**_act._reconciliation_core(), **integrity}),
        DecompositionForkAdjudication.from_dict({**_fork._make().to_dict(), **integrity}),
    )
    return {type(obj).SCHEMA: obj for obj in parsed}
