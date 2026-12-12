"""Cumulative historical wheel profiles (S15 -> S16 -> S17) for the governance tooling.

This module owns the canonical table of packaged modules per delivery stage and the pinned schema-bundle
digests of the historical stages. The governance tools run outside the wheel they inspect, so this module is
pure stdlib and must never import the packaged application package.

Each stage adds a delta of modules on top of its predecessor:

* S15 is the baseline (101 modules).
* S16 adds ``_S16_ONLY_MODULES`` (4 modules, 105 in total).
* S17 added ``_S17_ONLY_MODULES`` (9 modules, 114 in total).
* The current wheel also ships ``application.verified_read`` (115 in total). The S17 schema
  bundle is unchanged. Rebuild the wheel and its provenance and boundary evidence before
  using this profile. A previous 114-module wheel cannot satisfy the current allowlist.

Historical profiles are recovered by cumulative subtraction from the current profile, so the current module
set is the single literal that has to change when a stage adds modules.
"""
from __future__ import annotations

from collections.abc import Mapping
from itertools import accumulate
from types import MappingProxyType
from typing import Final

_S16_ONLY_MODULES: Final[frozenset[str]] = frozenset(
    {
        "smart_ads.application.incident_rollback_verification",
        "smart_ads.application.stabilization_verification",
        "smart_ads.contracts.incident_rollback",
        "smart_ads.contracts.stabilization",
    }
)
_S17_ONLY_MODULES: Final[frozenset[str]] = frozenset(
    {
        "smart_ads.application.legacy_surface_verification",
        "smart_ads.application.migration_completion_verification",
        "smart_ads.application.retention_effect_checks",
        "smart_ads.application.retention_schema_registry",
        "smart_ads.application.retirement_verification",
        "smart_ads.contracts.legacy_deployment",
        "smart_ads.contracts.legacy_inventory",
        "smart_ads.contracts.migration_completion",
        "smart_ads.contracts.retirement",
    }
)

# Packaging change only. Neither historical wheel contains the new reader.
_POST_S16_MODULES: Final[frozenset[str]] = _S17_ONLY_MODULES | {"smart_ads.application.verified_read"}

# Stage that precedes the first delta, then one (stage, modules added by that stage) entry per later stage.
_BASELINE_STAGE: Final[str] = "S15"
_PROFILE_DELTAS: Final[tuple[tuple[str, frozenset[str]], ...]] = (
    ("S16", _S16_ONLY_MODULES),
    ("S17", _POST_S16_MODULES),
)

EXPECTED_PACKAGED_MODULES: Final[frozenset[str]] = frozenset(
    {
        "smart_ads",
        "smart_ads.adapters",
        "smart_ads.adapters.consumer",
        "smart_ads.adapters.consumer.routing_analyzer",
        "smart_ads.adapters.duckdb",
        "smart_ads.adapters.duckdb.cli_engine",
        "smart_ads.adapters.pipeboard",
        "smart_ads.adapters.pipeboard.adapter",
        "smart_ads.adapters.pipeboard.reducer",
        "smart_ads.adapters.pipeboard.wire",
        "smart_ads.adapters.storage",
        "smart_ads.adapters.storage.object_store",
        "smart_ads.adapters.storage.parquet",
        "smart_ads.analytics",
        "smart_ads.analytics.cells",
        "smart_ads.analytics.certification",
        "smart_ads.analytics.formulas",
        "smart_ads.analytics.intelligence",
        "smart_ads.analytics.lattice",
        "smart_ads.analytics.policy",
        "smart_ads.analytics.replay_bundle",
        "smart_ads.analytics.reporting",
        "smart_ads.analytics.results",
        "smart_ads.application",
        "smart_ads.application.admission",
        "smart_ads.application.collection",
        "smart_ads.application.completeness",
        "smart_ads.application.conductor",
        "smart_ads.application.consumer_verification",
        "smart_ads.application.curation_pipeline",
        "smart_ads.application.duckdb_execution",
        "smart_ads.application.gate3_verification",
        "smart_ads.application.gate4_cutover_verification",
        "smart_ads.application.incident_rollback_verification",
        "smart_ads.application.legacy_surface_verification",
        "smart_ads.application.mcp_read_handler",
        "smart_ads.application.migration_completion_verification",
        "smart_ads.application.non_pr4_effect_verification",
        "smart_ads.application.predecessor_validators",
        "smart_ads.application.readiness_attestation_verification",
        "smart_ads.application.readiness_manifest_slots",
        "smart_ads.application.readiness_manifest_verification",
        "smart_ads.application.reconciliation_and_fork_verification",
        "smart_ads.application.retention_effect_checks",
        "smart_ads.application.retention_schema_registry",
        "smart_ads.application.retention_service",
        "smart_ads.application.retirement_verification",
        "smart_ads.application.rollback_drill_checks",
        "smart_ads.application.rollback_verification",
        "smart_ads.application.seam_parity",
        "smart_ads.application.shadow_acceptance_verification",
        "smart_ads.application.shadow_proof_verification",
        "smart_ads.application.stabilization_verification",
        "smart_ads.application.verified_read",
        "smart_ads.contracts",
        "smart_ads.contracts.activation_reconciliation",
        "smart_ads.contracts.consumer",
        "smart_ads.contracts.effects",
        "smart_ads.contracts.fork_adjudication",
        "smart_ads.contracts.gate3",
        "smart_ads.contracts.gate4_cutover",
        "smart_ads.contracts.git_provenance",
        "smart_ads.contracts.incident_rollback",
        "smart_ads.contracts.jcs",
        "smart_ads.contracts.legacy_deployment",
        "smart_ads.contracts.legacy_inventory",
        "smart_ads.contracts.migration_completion",
        "smart_ads.contracts.negative_security",
        "smart_ads.contracts.numerics",
        "smart_ads.contracts.operational_evidence",
        "smart_ads.contracts.pre_cutover_effects",
        "smart_ads.contracts.readiness_attestation",
        "smart_ads.contracts.readiness_manifest",
        "smart_ads.contracts.retention",
        "smart_ads.contracts.retirement",
        "smart_ads.contracts.rollback_events",
        "smart_ads.contracts.rollback_execution",
        "smart_ads.contracts.rollback_protocol",
        "smart_ads.contracts.scalars",
        "smart_ads.contracts.schemas",
        "smart_ads.contracts.seam",
        "smart_ads.contracts.shadow_acceptance",
        "smart_ads.contracts.shadow_calendar",
        "smart_ads.contracts.shadow_proof_set",
        "smart_ads.contracts.stabilization",
        "smart_ads.domain",
        "smart_ads.domain.capabilities",
        "smart_ads.domain.catalog",
        "smart_ads.domain.curation",
        "smart_ads.domain.pipeboard_contract",
        "smart_ads.domain.registry",
        "smart_ads.domain.resource_ref",
        "smart_ads.ports",
        "smart_ads.ports.cell_runtime",
        "smart_ads.ports.consumer",
        "smart_ads.ports.provider",
        "smart_ads.ports.storage",
        "smart_ads.reconciliation",
        "smart_ads.reconciliation.bundle_7b",
        "smart_ads.reconciliation.bundle_common",
        "smart_ads.reconciliation.bundle_evidence",
        "smart_ads.reconciliation.bundle_executions",
        "smart_ads.reconciliation.bundle_native",
        "smart_ads.reconciliation.bundle_reconcile",
        "smart_ads.reconciliation.bundle_record",
        "smart_ads.reconciliation.bundle_universe",
        "smart_ads.reconciliation.bundle_verify",
        "smart_ads.reconciliation.certification_7a",
        "smart_ads.reconciliation.tolerance",
        "smart_ads.transports",
        "smart_ads.transports.mcp",
        "smart_ads.transports.mcp.delegation",
        "smart_ads.transports.mcp.gateway",
        "smart_ads.transports.mcp.protocol",
        "smart_ads.transports.mcp.schemas",
    }
)

HISTORICAL_S16_PACKAGED_MODULES: Final[frozenset[str]] = EXPECTED_PACKAGED_MODULES - _POST_S16_MODULES
HISTORICAL_S15_PACKAGED_MODULES: Final[frozenset[str]] = HISTORICAL_S16_PACKAGED_MODULES - _S16_ONLY_MODULES

HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST: Final[str] = "sha256:a0f5b65d9a1ca05a3f82b0fb256dca027d3cc68e0afa3befa544127ae3006e83"
HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST: Final[str] = "sha256:e48582b5753c0ab65cde95315c30bffd2a78660222bc0d6ad107fef84c466086"

HISTORICAL_SCHEMA_BUNDLE_DIGESTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "S15": HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST,
        "S16": HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST,
    }
)


def _derive_historical_profiles(
    current: frozenset[str],
    baseline_stage: str,
    deltas: tuple[tuple[str, frozenset[str]], ...],
) -> Mapping[str, frozenset[str]]:
    """Peel each stage delta off ``current``, newest first, and return every stage older than the newest.

    With the deltas ``(S16, ...)`` and ``(S17, ...)`` and S17 as ``current``, subtracting the S17 delta yields
    the S16 profile and subtracting the S16 delta from that yields the S15 profile.
    """
    stages = (baseline_stage, *(stage for stage, _ in deltas))
    peeled = accumulate(
        (delta for _, delta in reversed(deltas)),
        lambda remaining, delta: remaining - delta,
        initial=current,
    )
    by_stage = dict(zip(reversed(stages), peeled, strict=True))
    return MappingProxyType({stage: by_stage[stage] for stage in stages[:-1]})


HISTORICAL_PACKAGED_MODULE_PROFILES: Final[Mapping[str, frozenset[str]]] = _derive_historical_profiles(
    EXPECTED_PACKAGED_MODULES, _BASELINE_STAGE, _PROFILE_DELTAS
)

HISTORICAL_PACKAGED_MODULES_BY_DIGEST: Final[Mapping[str, frozenset[str]]] = MappingProxyType(
    {
        HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST: HISTORICAL_S15_PACKAGED_MODULES,
        HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST: HISTORICAL_S16_PACKAGED_MODULES,
    }
)

# Every module set a wheel may legitimately ship, newest first: S17 (current), S16, S15.
ALLOWED_PACKAGED_MODULE_SETS: Final[tuple[frozenset[str], ...]] = (
    EXPECTED_PACKAGED_MODULES,
    HISTORICAL_S16_PACKAGED_MODULES,
    HISTORICAL_S15_PACKAGED_MODULES,
)


def resolve_expected_schema_bundle_digest(schema_bundle_digest: str | None) -> str | None:
    """Return ``schema_bundle_digest`` when it pins a known historical stage, otherwise ``None``.

    ``None`` means "no historical profile applies", which callers read as the current (S17) profile.
    """
    if isinstance(schema_bundle_digest, str) and schema_bundle_digest in HISTORICAL_PACKAGED_MODULES_BY_DIGEST:
        return schema_bundle_digest
    return None


def expected_packaged_modules_for_schema_bundle(schema_bundle_digest: str | None) -> frozenset[str]:
    """Return the packaged-module set pinned by a historical digest, or the current set for any other value."""
    resolved = resolve_expected_schema_bundle_digest(schema_bundle_digest)
    if resolved is None:
        return EXPECTED_PACKAGED_MODULES
    return HISTORICAL_PACKAGED_MODULES_BY_DIGEST[resolved]


def historical_schema_bundle_digest_for_modules(expected_modules: frozenset[str]) -> str | None:
    """Return the historical digest whose profile equals ``expected_modules``, otherwise ``None``.

    This is the reverse lookup used when a wheel is inspected first and its schema-bundle digest is derived
    from the modules it ships. The current (S17) profile has no pinned historical digest and returns ``None``.
    """
    for digest, modules in HISTORICAL_PACKAGED_MODULES_BY_DIGEST.items():
        if modules == expected_modules:
            return digest
    return None


__all__ = [
    "ALLOWED_PACKAGED_MODULE_SETS",
    "EXPECTED_PACKAGED_MODULES",
    "HISTORICAL_PACKAGED_MODULES_BY_DIGEST",
    "HISTORICAL_PACKAGED_MODULE_PROFILES",
    "HISTORICAL_S15_PACKAGED_MODULES",
    "HISTORICAL_S15_SCHEMA_BUNDLE_DIGEST",
    "HISTORICAL_S16_PACKAGED_MODULES",
    "HISTORICAL_S16_SCHEMA_BUNDLE_DIGEST",
    "HISTORICAL_SCHEMA_BUNDLE_DIGESTS",
    "expected_packaged_modules_for_schema_bundle",
    "historical_schema_bundle_digest_for_modules",
    "resolve_expected_schema_bundle_digest",
]
