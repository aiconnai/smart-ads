"""Shared Subproject-16 test helpers and real instances of the four S16 P1 envelopes.

Every check raises explicitly via `_expect()` (never plain `assert`) so suites remain active under `python -O`.
"""
from __future__ import annotations

from typing import Any

from smart_ads.contracts.incident_rollback import IncidentRollbackReceipt, IncidentRollbackResult
from smart_ads.contracts.stabilization import StabilizationHourBucket, StabilizationPeriodCompletionRecord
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

S16_P1_TYPES: tuple[type[Any], ...] = (
    StabilizationHourBucket,
    StabilizationPeriodCompletionRecord,
    IncidentRollbackResult,
    IncidentRollbackReceipt,
)


def s16_cores() -> dict[str, dict[str, Any]]:
    """Return one valid core (no `integrity`) per Subproject-16 schema, keyed by schema id."""
    from tests.contract import test_incident_rollback_contracts as _ir
    from tests.contract import test_stabilization_contracts as _st

    factories = (
        (StabilizationHourBucket, _st._bucket_core),
        (StabilizationPeriodCompletionRecord, _st._completion_core),
        (IncidentRollbackResult, _ir._result_core),
        (IncidentRollbackReceipt, _ir._receipt_core),
    )
    cores: dict[str, dict[str, Any]] = {}
    for cls, factory in factories:
        core = factory()
        _expect("integrity" not in core, f"{cls.__name__} core must not carry integrity")
        _expect(core.get("$schema") == cls.SCHEMA, f"{cls.__name__} core carries wrong $schema")
        cores[cls.SCHEMA] = core
    return cores


def s16_instances() -> dict[str, Any]:
    """Build one valid unsigned-integrity instance per Subproject-16 schema."""
    integrity = {"integrity": _integrity(signed=False)}
    by_schema = {cls.SCHEMA: cls for cls in S16_P1_TYPES}
    return {schema: by_schema[schema].from_dict({**core, **integrity}) for schema, core in s16_cores().items()}


__all__ = [
    "ALLOWED_STDLIB_IMPORTS",
    "MAX_FUNCTION_LINES",
    "MAX_MODULE_LINES",
    "S16_P1_TYPES",
    "_expect",
    "expect_line_budgets",
    "expect_no_asserts",
    "expect_pure_contract_module",
    "s16_cores",
    "s16_instances",
]
