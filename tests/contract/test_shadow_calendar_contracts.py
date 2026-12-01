"""Contract tests for the closed P1 business calendar and acceptance profile envelopes."""
from __future__ import annotations

import ast
import base64
import dataclasses
import datetime
import hashlib
from pathlib import Path
import sys
from typing import Any

import pytest

from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs, p1_content_digest
from smart_ads.contracts.numerics import PHASE1_BASE_METRICS
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.shadow_calendar import (
    ACCEPTANCE_METRIC_SET, AcceptanceProfile, BusinessCalendar, require_iso_date,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/shadow_calendar.py"
ALLOWED_SMART_ADS_IMPORTS = {
    f"smart_ads.contracts.{name}"
    for name in ("activation_reconciliation", "effects", "jcs", "numerics", "scalars")
}
MAX_FILE_LINES = 550
MAX_FUNCTION_LINES = 49


def _digest(tag: str) -> str:
    return "sha256:" + hashlib.sha256(tag.encode()).hexdigest()


def _loc(schema: str, tag: str) -> dict[str, Any]:
    return ArtifactLocator.from_digest(schema, _digest(tag)).to_dict()


def _sign(core: dict[str, Any]) -> dict[str, Any]:
    integrity: dict[str, Any] = {
        "key_id": "key:ed25519:" + "ab" * 32,
        "key_registry_snapshot_locator": _loc("smart_ads/key_authorization_registry/v1", "registry"),
    }
    integrity["content_digest"] = p1_content_digest({**core, "integrity": dict(integrity)})
    integrity["signature_base64"] = base64.b64encode(b"\x01" * 64).decode("ascii")
    return {**core, "integrity": integrity}


def _calendar_core() -> dict[str, Any]:
    # 2026-12-07 (Mon) .. 2026-12-13 (Sun)
    return {
        "$schema": BusinessCalendar.SCHEMA,
        "calendar_id": "calendar-br-2026-w50",
        "timezone": "America/Sao_Paulo",
        "covered_start_date": "2026-12-07",
        "covered_end_date": "2026-12-13",
        "business_dates": ["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-11"],
        "non_business_dates": ["2026-12-12", "2026-12-13"],
        "complete_coverage": True,
    }


def _profile_core() -> dict[str, Any]:
    return {
        "$schema": AcceptanceProfile.SCHEMA,
        "profile_id": "profile-001",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", "run"),
        "business_calendar_locator": _loc("smart_ads/business_calendar/v1", "calendar"),
        "business_calendar_digest": _digest("calendar"),
        "reporting_timezone": "America/Sao_Paulo",
        "metric_set": sorted(PHASE1_BASE_METRICS),
        "parity_rules_digest": _digest("parity-rules"),
        "operator_roles": ["principal:ops-a", "principal:ops-b"],
        "live_certification_head_locator": _loc("smart_ads/live_certification_head/v1", "head"),
        "live_certification_head_epoch": 3,
        "certified_fingerprint_digest": _digest("fingerprint"),
        "issued_at_utc": "2026-12-01T00:00:00Z",
        "valid_until_utc": "2026-12-31T23:59:59.999999Z",
    }


CASES = [
    pytest.param(BusinessCalendar, _calendar_core, 8, id="calendar"),
    pytest.param(AcceptanceProfile, _profile_core, 14, id="profile"),
]


def _reject(cls: Any, core: dict[str, Any], match: str | None = None) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        cls.from_dict(core)


# --- structural rules -------------------------------------------------------------------


def _module_tree() -> ast.Module:
    return ast.parse(MODULE_PATH.read_text(encoding="utf-8"))


def test_module_imports_only_pure_layers() -> None:
    imported: set[str] = set()
    for node in ast.walk(_module_tree()):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported.add(node.module or "")
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    smart = {name for name in imported if name.split(".")[0] == "smart_ads"}
    assert smart <= ALLOWED_SMART_ADS_IMPORTS
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    assert {name.split(".")[0] for name in imported - smart} <= stdlib


def test_module_line_budgets_and_no_asserts() -> None:
    tree = _module_tree()
    assert not any(isinstance(node, ast.Assert) for node in ast.walk(tree))
    paths = (MODULE_PATH, Path(__file__))
    assert sum(len(p.read_text(encoding="utf-8").splitlines()) for p in paths) <= MAX_FILE_LINES
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.end_lineno is not None
                assert node.end_lineno - node.lineno + 1 <= MAX_FUNCTION_LINES, node.name


# --- class surface ---------------------------------------------------------------------


def test_schema_and_prefix_constants() -> None:
    assert BusinessCalendar.SCHEMA == "smart_ads/business_calendar/v1"
    assert BusinessCalendar.P1_DOMAIN_PREFIX == "SMART-ADS:BUSINESS-CALENDAR:V1\n"
    assert AcceptanceProfile.SCHEMA == "smart_ads/acceptance_profile/v1"
    assert AcceptanceProfile.P1_DOMAIN_PREFIX == "SMART-ADS:ACCEPTANCE-PROFILE:V1\n"
    for cls in (BusinessCalendar, AcceptanceProfile):
        assert ADR_P1_DOMAIN_PREFIXES[cls.SCHEMA] == cls.P1_DOMAIN_PREFIX


@pytest.mark.parametrize(("cls", "factory", "count"), CASES)
def test_core_keys_closed_and_frozen_slots(cls: Any, factory: Any, count: int) -> None:
    assert cls.CORE_KEYS == frozenset(factory())
    assert cls.KEYS == cls.CORE_KEYS | {"integrity"}
    assert len(cls.CORE_KEYS) == count
    params = cls.__dataclass_params__
    assert params.frozen and hasattr(cls, "__slots__")
    obj = cls.from_dict(factory())
    with pytest.raises(dataclasses.FrozenInstanceError):
        obj.integrity = None


@pytest.mark.parametrize(("cls", "factory", "count"), CASES)
def test_roundtrip_unsigned_and_signed(cls: Any, factory: Any, count: int) -> None:
    core = factory()
    obj = cls.from_dict(core)
    assert obj.to_dict() == core
    assert obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core))
    signed = _sign(core)
    sobj = cls.from_dict(signed, require_signed=True)
    assert sobj.to_dict() == signed and sobj.integrity is not None and sobj.integrity.is_signed
    assert cls.from_dict(sobj.to_dict(), require_signed=True) == sobj


@pytest.mark.parametrize(("cls", "factory", "count"), CASES)
def test_envelope_rejections(cls: Any, factory: Any, count: int) -> None:
    core = factory()
    _reject(cls, {**core, "extra": 1})
    missing = dict(core)
    missing.pop(sorted(k for k in core if k != "$schema")[0])
    _reject(cls, missing)
    _reject(cls, {**core, "$schema": "smart_ads/other/v1"})
    with pytest.raises(ClosedValidationError):
        cls.from_dict(core, require_signed=True)
    signed = _sign(core)
    tampered = {**signed, "integrity": {**signed["integrity"], "content_digest": _digest("x")}}
    _reject(cls, tampered, "content_digest")
    with pytest.raises(ClosedValidationError):
        cls.from_dict(core, require_signed=1)
    _reject(cls, [core])


# --- BusinessCalendar --------------------------------------------------------------------


def test_require_iso_date_is_strict() -> None:
    assert require_iso_date("2026-02-28", field_name="d") == datetime.date(2026, 2, 28)

    class SubStr(str):
        pass

    for bad in ("2026-02-30", "2026-2-01", "2026-02-01T00:00:00Z", " 2026-02-01", SubStr("2026-02-01"), 20260201, None):
        with pytest.raises(ClosedValidationError):
            require_iso_date(bad, field_name="d")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("calendar_id", ""), ("calendar_id", " cal"), ("calendar_id", 7),
        ("timezone", "UTC"), ("timezone", "america/sao_paulo"),
        ("covered_start_date", "2026-12-14"), ("covered_end_date", "2026-12-06"),
        ("covered_start_date", "2026-13-01"), ("complete_coverage", False),
        ("complete_coverage", 1), ("complete_coverage", "true"),
        ("business_dates", []), ("business_dates", "2026-12-07"),
        ("non_business_dates", None),
    ],
)
def test_calendar_field_rejections(field: str, value: Any) -> None:
    _reject(BusinessCalendar, {**_calendar_core(), field: value})


@pytest.mark.parametrize(
    ("biz", "non"),
    [
        (["2026-12-08", "2026-12-07", "2026-12-09", "2026-12-10", "2026-12-11"], ["2026-12-12", "2026-12-13"]),
        (["2026-12-07", "2026-12-07", "2026-12-09", "2026-12-10", "2026-12-11"], ["2026-12-12", "2026-12-13"]),
        (["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10"], ["2026-12-12", "2026-12-13"]),
        (["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-11"], ["2026-12-11", "2026-12-13"]),
        (["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-11"], ["2026-12-12", "2026-12-14"]),
        (["2026-12-06", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-11"], ["2026-12-12", "2026-12-13"]),
        (["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-11", "2026-12-12"], ["2026-12-12", "2026-12-13"]),
        (["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-11", "2026-12-12", "2026-12-13"], ["2026-12-14"]),
        (["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", "2026-12-11"], ["2026-12-13", "2026-12-12"]),
        (["2026-12-07", "2026-12-08", "2026-12-09", "2026-12-10", 20261211], ["2026-12-12", "2026-12-13"]),
    ],
)
def test_calendar_partition_rejections(biz: list[Any], non: list[Any]) -> None:
    _reject(BusinessCalendar, {**_calendar_core(), "business_dates": biz, "non_business_dates": non})


def test_calendar_accepts_single_day_and_no_non_business_days() -> None:
    core = {
        **_calendar_core(),
        "covered_start_date": "2026-12-07", "covered_end_date": "2026-12-07",
        "business_dates": ["2026-12-07"], "non_business_dates": [],
    }
    assert BusinessCalendar.from_dict(core).non_business_dates == ()
    huge = {**_calendar_core(), "covered_start_date": "0001-01-01", "covered_end_date": "9999-12-31"}
    _reject(BusinessCalendar, huge, "cover exactly")


def test_calendar_constructor_normalizes_to_tuples_and_requires_typed_values() -> None:
    kw = {k: v for k, v in _calendar_core().items() if k != "$schema"}
    obj = BusinessCalendar(**kw)
    assert type(obj.business_dates) is tuple and type(obj.non_business_dates) is tuple
    with pytest.raises(ClosedValidationError):
        BusinessCalendar(**{**kw, "business_dates": iter(kw["business_dates"])})
    with pytest.raises(ClosedValidationError):
        BusinessCalendar(**kw, integrity="nope")  # type: ignore[arg-type]


def test_is_consecutive_business_dates() -> None:
    cal = BusinessCalendar.from_dict(_calendar_core())
    assert cal.is_consecutive_business_dates(["2026-12-07"])
    assert cal.is_consecutive_business_dates(("2026-12-08", "2026-12-09", "2026-12-10"))
    assert cal.is_consecutive_business_dates(list(cal.business_dates))
    assert not cal.is_consecutive_business_dates([])
    assert not cal.is_consecutive_business_dates(["2026-12-07", "2026-12-09"])
    assert not cal.is_consecutive_business_dates(["2026-12-08", "2026-12-07"])
    assert not cal.is_consecutive_business_dates(["2026-12-11", "2026-12-12"])
    assert not cal.is_consecutive_business_dates(["2026-12-10", "2026-12-11", "2026-12-14"])
    assert not cal.is_consecutive_business_dates(["2026-12-12"])
    assert not cal.is_consecutive_business_dates("2026-12-07")  # type: ignore[arg-type]
    assert not cal.is_consecutive_business_dates([20261207])  # type: ignore[list-item]


def test_calendar_over_weekend_and_holiday_supports_cross_week_chain() -> None:
    core = {
        **_calendar_core(),
        "covered_end_date": "2026-12-15",
        "business_dates": ["2026-12-07", "2026-12-08", "2026-12-10", "2026-12-11", "2026-12-14", "2026-12-15"],
        "non_business_dates": ["2026-12-09", "2026-12-12", "2026-12-13"],
    }
    cal = BusinessCalendar.from_dict(core)
    assert cal.is_consecutive_business_dates(["2026-12-08", "2026-12-10", "2026-12-11", "2026-12-14", "2026-12-15"])


# --- AcceptanceProfile -------------------------------------------------------------------


def test_profile_metric_set_constant() -> None:
    assert ACCEPTANCE_METRIC_SET == tuple(sorted(PHASE1_BASE_METRICS))
    assert AcceptanceProfile.from_dict(_profile_core()).metric_set == ACCEPTANCE_METRIC_SET


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("profile_id", ""), ("profile_id", "id\n"),
        ("migration_run_context_locator", _loc("smart_ads/business_calendar/v1", "x")),
        ("business_calendar_locator", _loc("smart_ads/acceptance_profile/v1", "x")),
        ("live_certification_head_locator", _loc("smart_ads/live_certification_certificate/v1", "x")),
        ("business_calendar_digest", "sha256:" + "A" * 64), ("parity_rules_digest", "abc"),
        ("certified_fingerprint_digest", None),
        ("reporting_timezone", "Z"),
        ("metric_set", []), ("metric_set", list(reversed(sorted(PHASE1_BASE_METRICS)))),
        ("metric_set", sorted(PHASE1_BASE_METRICS)[:-1]),
        ("metric_set", [*sorted(PHASE1_BASE_METRICS), "metric:extra_v1"]), ("metric_set", "metric:clicks_v1"),
        ("operator_roles", []), ("operator_roles", ["principal:b", "principal:a"]),
        ("operator_roles", ["principal:a", "principal:a"]), ("operator_roles", ["key:a"]),
        ("operator_roles", ["principal:"]), ("operator_roles", "principal:a"),
        ("live_certification_head_epoch", 0), ("live_certification_head_epoch", -1),
        ("live_certification_head_epoch", True), ("live_certification_head_epoch", 1.0),
        ("live_certification_head_epoch", "1"), ("live_certification_head_epoch", 2**53),
        ("issued_at_utc", "2026-12-01T00:00:00+00:00"), ("valid_until_utc", "2026-12-31"),
        ("valid_until_utc", "2026-12-01T00:00:00Z"), ("valid_until_utc", "2026-11-30T23:59:59Z"),
    ],
)
def test_profile_field_rejections(field: str, value: Any) -> None:
    _reject(AcceptanceProfile, {**_profile_core(), field: value})


def test_profile_accepts_single_operator_and_epoch_one() -> None:
    core = {**_profile_core(), "operator_roles": ["principal:solo"], "live_certification_head_epoch": 1}
    obj = AcceptanceProfile.from_dict(core)
    assert obj.operator_roles == ("principal:solo",) and obj.live_certification_head_epoch == 1


def test_profile_constructor_rejects_untyped_locator() -> None:
    kw = {k: v for k, v in _profile_core().items() if k != "$schema"}
    kw.update({
        name: ArtifactLocator.from_dict(kw[name])
        for name in ("migration_run_context_locator", "business_calendar_locator", "live_certification_head_locator")
    })
    obj = AcceptanceProfile(**kw)
    assert type(obj.metric_set) is tuple and type(obj.operator_roles) is tuple
    with pytest.raises(ClosedValidationError):
        AcceptanceProfile(**{**kw, "business_calendar_locator": _profile_core()["business_calendar_locator"]})
