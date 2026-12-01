"""Real instances of the nine Subproject-14 rollback P1 envelopes for descriptor parity and retention tests."""
from __future__ import annotations

from typing import Any

from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord,
    FeatureFlagReadbackRecord,
    RollbackDrainRecord,
    RollbackToggleEvent,
)
from smart_ads.contracts.rollback_execution import RollbackQueryLog, RollbackTestReceipt, RollbackToggleResult
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord, RollbackTestProtocol
from tests.contract import test_rollback_events_contracts as _events
from tests.contract import test_rollback_execution_contracts as _execution
from tests.contract import test_rollback_protocol_contracts as _protocol

S14_P1_TYPES: tuple[type[Any], ...] = (
    RollbackPrestateRecord,
    RollbackTestProtocol,
    RollbackToggleEvent,
    FeatureFlagAckRecord,
    RollbackDrainRecord,
    FeatureFlagReadbackRecord,
    RollbackQueryLog,
    RollbackToggleResult,
    RollbackTestReceipt,
)


def s14_cores() -> dict[str, dict[str, Any]]:
    """Return one valid core (no ``integrity``) per Subproject-14 schema, keyed by schema id."""
    factories = (
        (RollbackPrestateRecord, _protocol._prestate_core),
        (RollbackTestProtocol, _protocol._protocol_core),
        (RollbackToggleEvent, _events._toggle),
        (FeatureFlagAckRecord, _events._ack),
        (RollbackDrainRecord, _events._drain),
        (FeatureFlagReadbackRecord, _events._readback),
        (RollbackQueryLog, _execution._log_core),
        (RollbackToggleResult, _execution._toggle_core),
        (RollbackTestReceipt, _execution._receipt_core),
    )
    return {cls.SCHEMA: factory() for cls, factory in factories}


def s14_instances() -> dict[str, Any]:
    """Build one valid, unsigned-integrity instance per Subproject-14 schema."""
    integrity = {"integrity": _protocol._integrity(signed=False)}
    by_schema = {cls.SCHEMA: cls for cls in S14_P1_TYPES}
    return {schema: by_schema[schema].from_dict({**core, **integrity}) for schema, core in s14_cores().items()}
