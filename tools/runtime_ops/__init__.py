"""Post-restore verification, table digests, and portability helpers for PostgreSQL 18 (NON-PRODUCTION)."""
from __future__ import annotations

from tools.runtime_ops.restore_verify import (
    ALLOWED_DRILL_IDS,
    RestoreDrillReport,
    build_restore_drill_report,
    verify_catalog_post_restore,
    verify_d4_post_restore,
    verify_provider_post_restore,
)
from tools.runtime_ops.table_digest import (
    RestoreVerificationError,
    RuntimeOpsError,
    SchemaInventoryDigest,
    TableSnapshotDigest,
    combine_table_digests,
    compute_schema_inventory,
    compute_table_digest,
    read_pg_system_identifier,
    validate_schema_inventory,
    verify_inventory_parity,
)

__all__ = [
    "ALLOWED_DRILL_IDS",
    "RestoreDrillReport",
    "RestoreVerificationError",
    "RuntimeOpsError",
    "SchemaInventoryDigest",
    "TableSnapshotDigest",
    "build_restore_drill_report",
    "combine_table_digests",
    "compute_schema_inventory",
    "compute_table_digest",
    "read_pg_system_identifier",
    "validate_schema_inventory",
    "verify_catalog_post_restore",
    "verify_d4_post_restore",
    "verify_inventory_parity",
    "verify_provider_post_restore",
]
