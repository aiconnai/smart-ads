"""Shared Subproject-15 test helpers and real instances of the nine S15 P1 envelopes.

Every check here raises explicitly (never a plain ``assert``) so the suites stay effective under ``python -O``.
The module-hygiene helpers are the Subproject-14 ones, re-exported so S15 suites depend on a single seam; the
envelope factories are imported lazily from the S15 contract test modules inside `s15_cores` to avoid an import
cycle.
"""
from __future__ import annotations

from typing import Any

from smart_ads.contracts.gate4_cutover import CutoverExecutionResult, Gate4FreshnessProfile, Gate4VerificationRecord
from smart_ads.contracts.pre_cutover_effects import DeploymentConfigExecutionResult, WorkloadIdentityExecutionResult
from smart_ads.contracts.readiness_attestation import ReadinessAttestation, ReadinessAttestationPayload
from smart_ads.contracts.readiness_manifest import ManifestValidationRecord, MigrationManifest
from tests.contract._s14_instances import (
    ALLOWED_STDLIB_IMPORTS,
    MAX_FUNCTION_LINES,
    MAX_MODULE_LINES,
    _expect,
    _integrity,
    expect_line_budgets,
    expect_no_asserts,
    expect_pure_contract_module,
)

S15_P1_TYPES: tuple[type[Any], ...] = (
    WorkloadIdentityExecutionResult,
    DeploymentConfigExecutionResult,
    MigrationManifest,
    ManifestValidationRecord,
    ReadinessAttestationPayload,
    ReadinessAttestation,
    Gate4FreshnessProfile,
    Gate4VerificationRecord,
    CutoverExecutionResult,
)


def s15_cores() -> dict[str, dict[str, Any]]:
    """Return one valid core (no ``integrity``) per Subproject-15 schema, keyed by schema id."""
    from tests.contract import test_gate4_cutover_contracts as _gate4
    from tests.contract import test_pre_cutover_effects_contracts as _pre
    from tests.contract import test_readiness_attestation_contracts as _attestation
    from tests.contract import test_readiness_manifest_contracts as _manifest

    factories = (
        (WorkloadIdentityExecutionResult, _pre._wi_result),
        (DeploymentConfigExecutionResult, _pre._dep_result),
        (MigrationManifest, _manifest._manifest_core),
        (ManifestValidationRecord, _manifest._record_core),
        (ReadinessAttestationPayload, _attestation._payload_core),
        (ReadinessAttestation, _attestation._attestation_core),
        (Gate4FreshnessProfile, _gate4._profile_core),
        (Gate4VerificationRecord, _gate4._record_core),
        (CutoverExecutionResult, _gate4._result_core),
    )
    cores: dict[str, dict[str, Any]] = {}
    for cls, factory in factories:
        core = factory()
        _expect("integrity" not in core, f"{cls.__name__} core must not carry integrity")
        _expect(core.get("$schema") == cls.SCHEMA, f"{cls.__name__} core carries the wrong $schema")
        cores[cls.SCHEMA] = core
    return cores


def s15_instances() -> dict[str, Any]:
    """Build one valid, unsigned-integrity instance per Subproject-15 schema."""
    integrity = {"integrity": _integrity(signed=False)}
    by_schema = {cls.SCHEMA: cls for cls in S15_P1_TYPES}
    return {schema: by_schema[schema].from_dict({**core, **integrity}) for schema, core in s15_cores().items()}


__all__ = [
    "ALLOWED_STDLIB_IMPORTS",
    "MAX_FUNCTION_LINES",
    "MAX_MODULE_LINES",
    "S15_P1_TYPES",
    "_expect",
    "expect_line_budgets",
    "expect_no_asserts",
    "expect_pure_contract_module",
    "s15_cores",
    "s15_instances",
]
