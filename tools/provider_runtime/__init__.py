"""NON-PRODUCTION live provider lifecycle with a durable one-way reservation ledger (P0.2).

Lives outside the ``smart_ads`` wheel on purpose (``tests/contract/test_packaging_boundary.py``
fixes the packaged module set). Standard library plus imports of existing ``smart_ads`` types only.
Every trusted input is constructor-injected; with a missing port the factory returns
``NOT_INSTALLED`` and never falls back to a local adapter. ``effect_authorized`` semantics of the
repository are unchanged: this package authorizes nothing by itself.
"""
from __future__ import annotations

from tools.provider_runtime.backends import (
    POSTGRESQL_DIALECT,
    SQLITE_DIALECT,
    ConnectionFactory,
    LedgerDialect,
    apply_pg_migrations,
)
from tools.provider_runtime.executor import (
    NOT_INSTALLED,
    FinalizedConsumption,
    LiveProviderExecutor,
    create_live_provider_executor,
    execute_live_call,
)
from tools.provider_runtime.ports import RestorationQuarantineError
from tools.provider_runtime.quarantine import (
    QuarantineRecord,
    ReconciliationVerifierPort,
    RestorationQuarantineStatus,
    SignedReconciliation,
)
from tools.provider_runtime.reservation_ledger import (
    ReservationFacts,
    ReservationKey,
    ReservationLedger,
    ReservationRow,
)
from tools.provider_runtime.reservation_service import LiveReservationService
from tools.provider_runtime.tx_events import RetryableFailureObserver, TxEventRecorder, TxEventRecorderError

__all__ = [
    "NOT_INSTALLED",
    "POSTGRESQL_DIALECT",
    "SQLITE_DIALECT",
    "ConnectionFactory",
    "FinalizedConsumption",
    "LedgerDialect",
    "LiveProviderExecutor",
    "LiveReservationService",
    "QuarantineRecord",
    "ReconciliationVerifierPort",
    "ReservationFacts",
    "ReservationKey",
    "ReservationLedger",
    "ReservationRow",
    "RestorationQuarantineError",
    "RestorationQuarantineStatus",
    "RetryableFailureObserver",
    "SignedReconciliation",
    "TxEventRecorder",
    "TxEventRecorderError",
    "apply_pg_migrations",
    "create_live_provider_executor",
    "execute_live_call",
]
