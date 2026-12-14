"""NON-PRODUCTION durable catalog transaction runtime for ``GlobalDatasetCatalogService`` (P0.1).

Lives outside the ``smart_ads`` wheel on purpose.  All trusted inputs (ledger connection factory, durable
object store, Parquet codec, fault hook) are injected through constructors; this package reads no
environment, performs no network I/O of its own and never consults a wall clock.  It does not authorize any
provider effect (``effect_authorized`` behaviour elsewhere is unchanged).  See ``SETUP-AND-RECOVERY.md``.
"""
from __future__ import annotations

from tools.catalog_runtime.backends import (
    POSTGRESQL_DIALECT, SQLITE_DIALECT, ConnectionFactory, LedgerDialect, sqlite_connection_factory,
)
from tools.catalog_runtime.ledger import (
    AmbiguousCutPending, CasConflict, CatalogLedger, LedgerError, LedgerNotInstalled, LedgerTamperError,
    PublicationPending,
)
from tools.catalog_runtime.service import (
    NOT_INSTALLED, CutRequest, DurableCatalogTransactionService, PublicationObservation, PublicationState,
    ReconcileReport, build_durable_catalog_service,
)
from tools.catalog_runtime.staging import StagingCellObjectStore

__all__ = [
    "AmbiguousCutPending", "CasConflict", "CatalogLedger", "ConnectionFactory", "CutRequest",
    "DurableCatalogTransactionService", "LedgerDialect", "LedgerError", "LedgerNotInstalled", "LedgerTamperError",
    "NOT_INSTALLED", "POSTGRESQL_DIALECT", "PublicationObservation", "PublicationPending", "PublicationState",
    "ReconcileReport", "SQLITE_DIALECT", "StagingCellObjectStore",
    "build_durable_catalog_service", "sqlite_connection_factory",
]
