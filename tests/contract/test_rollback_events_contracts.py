"""Contract tests for rollback toggle, flag-ack, drain and flag-readback P1 event envelopes."""
from __future__ import annotations

import ast
import dataclasses
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import rollback_events as rev
from smart_ads.contracts import rollback_protocol as rp
from smart_ads.contracts.effects import AuthorizationReceipt
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord,
    FeatureFlagReadbackRecord,
    RollbackDrainRecord,
    RollbackToggleEvent,
)
from smart_ads.contracts.scalars import ClosedValidationError
from tests.contract._s14_instances import (
    _digest,
    _expect,
    _integrity,
    _loc,
    _sign,
    expect_line_budgets,
    expect_no_asserts,
    expect_pure_contract_module,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/rollback_events.py"
_RUN = "smart_ads/migration_run_context/v1"
_CLOCK = "smart_ads/clock_attestation/v1"
_FLAG = "ibvi_ads_gateway"
_ROUTE = "/ibvi-ads"
_IDS = ["bp-0000", "bp-0001", "bp-0002"]
_TS = "2026-12-01T10:00:00.250000Z"
_EPOCH_MS = 1_796_119_200_250


def _common(schema: str) -> dict[str, Any]:
    return {
        "$schema": schema,
        "migration_run_context_locator": _loc(_RUN, "run"),
        "rollback_mode": "rollback_test",
        "clock_attestation_locator": _loc(_CLOCK, "clock"),
    }


def _toggle() -> dict[str, Any]:
    return {
        **_common(RollbackToggleEvent.SCHEMA),
        "authorization_locator": _loc(AuthorizationReceipt.SCHEMA, "auth"),
        "flag_key": _FLAG,
        "target_flag_enabled": False,
        "routing_target": _ROUTE,
        "boundary_query_ids": list(_IDS),
        "toggled_at_utc": _TS,
        "toggle_epoch_ms": _EPOCH_MS,
    }


def _ack() -> dict[str, Any]:
    return {
        **_common(FeatureFlagAckRecord.SCHEMA),
        "toggle_event_locator": _loc(RollbackToggleEvent.SCHEMA, "toggle"),
        "flag_key": _FLAG,
        "observed_flag_enabled": False,
        "routing_target": _ROUTE,
        "observed_boundary_query_ids": list(_IDS),
        "acked_at_utc": _TS,
        "ack_epoch_ms": _EPOCH_MS,
    }


def _drain() -> dict[str, Any]:
    return {
        **_common(RollbackDrainRecord.SCHEMA),
        "toggle_event_locator": _loc(RollbackToggleEvent.SCHEMA, "toggle"),
        "drained_query_ids": list(_IDS),
        "all_inflight_drained": True,
        "drained_at_utc": _TS,
        "drain_epoch_ms": _EPOCH_MS,
    }


def _readback() -> dict[str, Any]:
    return {
        **_common(FeatureFlagReadbackRecord.SCHEMA),
        "drain_record_locator": _loc(RollbackDrainRecord.SCHEMA, "drain"),
        "flag_key": _FLAG,
        "observed_flag_enabled": False,
        "routing_target": _ROUTE,
        "post_drain_confirmed": True,
        "readback_at_utc": _TS,
        "readback_epoch_ms": _EPOCH_MS,
    }


# cls, factory, core-key count (incl. $schema), (utc, epoch) pair, id-list field
CASES = [
    pytest.param(RollbackToggleEvent, _toggle, 11, ("toggled_at_utc", "toggle_epoch_ms"), "boundary_query_ids", id="toggle"),
    pytest.param(FeatureFlagAckRecord, _ack, 11, ("acked_at_utc", "ack_epoch_ms"), "observed_boundary_query_ids", id="ack"),
    pytest.param(RollbackDrainRecord, _drain, 9, ("drained_at_utc", "drain_epoch_ms"), "drained_query_ids", id="drain"),
    pytest.param(FeatureFlagReadbackRecord, _readback, 11, ("readback_at_utc", "readback_epoch_ms"), None, id="readback"),
]
CLS_CASES = [pytest.param(p.values[0], p.values[1], id=p.id) for p in CASES]
TIME_CASES = [pytest.param(p.values[0], p.values[1], p.values[3], id=p.id) for p in CASES]
ID_CASES = [pytest.param(p.values[0], p.values[1], p.values[4], id=p.id) for p in CASES if p.values[4]]
# (cls, factory, field, literal expected)
BOOL_CASES = [
    pytest.param(RollbackToggleEvent, _toggle, "target_flag_enabled", False, id="toggle-target"),
    pytest.param(FeatureFlagAckRecord, _ack, "observed_flag_enabled", False, id="ack-observed"),
    pytest.param(RollbackDrainRecord, _drain, "all_inflight_drained", True, id="drain-all"),
    pytest.param(FeatureFlagReadbackRecord, _readback, "observed_flag_enabled", False, id="readback-observed"),
    pytest.param(FeatureFlagReadbackRecord, _readback, "post_drain_confirmed", True, id="readback-confirmed"),
]
FLAG_CASES = [p for p in CLS_CASES if p.id != "drain"]
# (cls, factory, locator field, expected schema)
LOCATOR_CASES = [
    pytest.param(RollbackToggleEvent, _toggle, "authorization_locator", AuthorizationReceipt.SCHEMA, id="toggle-auth"),
    pytest.param(FeatureFlagAckRecord, _ack, "toggle_event_locator", rp.ROLLBACK_TOGGLE_EVENT_SCHEMA, id="ack-toggle"),
    pytest.param(RollbackDrainRecord, _drain, "toggle_event_locator", rp.ROLLBACK_TOGGLE_EVENT_SCHEMA, id="drain-toggle"),
    pytest.param(FeatureFlagReadbackRecord, _readback, "drain_record_locator", rp.ROLLBACK_DRAIN_RECORD_SCHEMA, id="rb-drain"),
]


# --- class surface and module hygiene -------------------------------------------------


def test_fixture_epoch_is_exact_conversion() -> None:
    _expect(rp.utc_iso_to_epoch_ms(_TS, field_name="t") == _EPOCH_MS)


@pytest.mark.parametrize(("cls", "factory", "count", "time_pair", "id_field"), CASES)
def test_core_keys_are_closed(cls: Any, factory: Any, count: int, time_pair: Any, id_field: Any) -> None:
    _expect(cls.CORE_KEYS == frozenset(factory()))
    _expect(len(cls.CORE_KEYS) == count)
    _expect(cls.KEYS == cls.CORE_KEYS | {"integrity"})
    _expect(cls.__dataclass_params__.frozen and hasattr(cls, "__slots__"))
    _expect({f.name for f in dataclasses.fields(cls)} == (cls.KEYS - {"$schema"}))
    _expect(set(time_pair) <= cls.CORE_KEYS)
    _expect("evidence_digest" not in cls.CORE_KEYS)


def test_schemas_and_prefixes_reuse_rollback_protocol_constants() -> None:
    expected = (
        (RollbackToggleEvent, rp.ROLLBACK_TOGGLE_EVENT_SCHEMA, "SMART-ADS:ROLLBACK-TOGGLE:V1\n"),
        (FeatureFlagAckRecord, rp.FEATURE_FLAG_ACK_RECORD_SCHEMA, "SMART-ADS:ROLLBACK-FLAG-ACK:V1\n"),
        (RollbackDrainRecord, rp.ROLLBACK_DRAIN_RECORD_SCHEMA, "SMART-ADS:ROLLBACK-DRAIN:V1\n"),
        (FeatureFlagReadbackRecord, rp.FEATURE_FLAG_READBACK_RECORD_SCHEMA, "SMART-ADS:ROLLBACK-FLAG-READBACK:V1\n"),
    )
    for cls, schema, prefix in expected:
        _expect(cls.SCHEMA is schema and schema in rp.ROLLBACK_SCHEMAS)
        _expect(cls.P1_DOMAIN_PREFIX == prefix == ADR_P1_DOMAIN_PREFIXES[schema])
    _expect(rev.ROLLBACK_EVENT_CLASSES == tuple(cls for cls, _, _ in expected))


def test_module_reuses_protocol_helpers_without_duplicating_literals() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    docstrings = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body
        and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)
    }
    code_strings = [
        n.value for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings
    ]
    for literal in ("smart_ads/", "/ibvi-ads", "rollback_test", "incident_rollback", "SMART-ADS:"):
        _expect(not any(literal in s for s in code_strings), literal)
    defined = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    for helper in ("require_rollback_mode", "require_literal_false", "require_literal_true",
                   "utc_iso_to_epoch_ms", "sorted_unique_ids", "_require_exact_int", "_require_exact_str"):
        _expect(helper not in defined)
        _expect(getattr(rev, helper) is getattr(rp, helper))


def test_module_imports_only_pure_layers() -> None:
    expect_pure_contract_module(MODULE_PATH)


def test_module_line_budgets_and_no_plain_asserts() -> None:
    expect_line_budgets(MODULE_PATH, Path(__file__))
    expect_no_asserts(Path(__file__))


# --- happy path, round trips, signatures ----------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    _expect(obj.to_dict() == core)
    _expect(obj.integrity is None)
    _expect(obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core)))
    _expect(obj.locator().artifact_type == cls.SCHEMA)
    _expect(cls.from_dict(obj.to_dict()) == obj)
    _expect(hash(obj) == hash(cls.from_dict(core)))
    with_unsigned = {**core, "integrity": _integrity(signed=False)}
    _expect(cls.from_dict(with_unsigned).to_dict() == with_unsigned)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_signed_round_trip_and_tamper(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    obj = cls.from_dict(signed, require_signed=True)
    _expect(obj.to_dict() == signed and obj.integrity.is_signed)
    with pytest.raises(ClosedValidationError):
        cls.from_dict(factory(), require_signed=True)
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), "integrity": _integrity(signed=False)}, require_signed=True)
    tampered = {**signed, "integrity": {**signed["integrity"], "content_digest": _digest("other")}}
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(tampered)
    with pytest.raises(ClosedValidationError, match="require_signed"):
        cls.from_dict(factory(), require_signed=1)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_signed_body_mutation_breaks_digest(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    mutated = {**signed, "clock_attestation_locator": _loc(_CLOCK, "other-clock")}
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(mutated)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
@pytest.mark.parametrize("mode", ["rollback_test", "incident_rollback"])
def test_both_rollback_modes_accepted(cls: Any, factory: Any, mode: str) -> None:
    core = {**factory(), "rollback_mode": mode}
    _expect(cls.from_dict(core).rollback_mode == mode)
    _expect(mode in rp.ROLLBACK_MODES)


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
@pytest.mark.parametrize("bad", ["rollback", "ROLLBACK_TEST", "", None, 1, True])
def test_bad_rollback_mode_rejected(cls: Any, factory: Any, bad: Any) -> None:
    with pytest.raises(ClosedValidationError, match="rollback_mode"):
        cls.from_dict({**factory(), "rollback_mode": bad})


# --- closed keys ----------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_extra_missing_and_schema_keys_rejected(cls: Any, factory: Any) -> None:
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), "extra": 1})
    for key in factory():
        core = factory()
        del core[key]
        with pytest.raises(ClosedValidationError):
            cls.from_dict(core)
    with pytest.raises(ClosedValidationError, match="schema"):
        cls.from_dict({**factory(), "$schema": rp.ROLLBACK_TEST_RECEIPT_SCHEMA})
    with pytest.raises(ClosedValidationError, match="schema"):
        cls.from_dict({**factory(), "$schema": None})
    with pytest.raises(ClosedValidationError):
        cls.from_dict([factory()])


# --- booleans, flag key, routing target ------------------------------------------------


@pytest.mark.parametrize(("cls", "factory", "field", "literal"), BOOL_CASES)
def test_literal_booleans_reject_int_string_and_opposite(cls: Any, factory: Any, field: str, literal: bool) -> None:
    _expect(getattr(cls.from_dict(factory()), field) is literal)
    for bad in (not literal, int(literal), str(literal).lower(), None, float(literal)):
        with pytest.raises(ClosedValidationError, match=f"{field}.*literal {str(literal).lower()}"):
            cls.from_dict({**factory(), field: bad})


@pytest.mark.parametrize(("cls", "factory"), FLAG_CASES)
def test_flag_key_and_routing_target_strict(cls: Any, factory: Any) -> None:
    for bad in ("", " ibvi_ads_gateway", "ibvi\x00ads", 1, None):
        with pytest.raises(ClosedValidationError, match="flag_key"):
            cls.from_dict({**factory(), "flag_key": bad})
    for bad in ("/legacy", "/ibvi-ads/", "", None, 1):
        with pytest.raises(ClosedValidationError, match="routing_target"):
            cls.from_dict({**factory(), "routing_target": bad})
    _expect(cls.from_dict(factory()).routing_target == rp.SHADOW_ROUTING_TARGET)


# --- locators -------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory", "field", "schema"), LOCATOR_CASES)
def test_typed_predecessor_locator(cls: Any, factory: Any, field: str, schema: str) -> None:
    obj = cls.from_dict(factory())
    _expect(getattr(obj, field).artifact_type == schema)
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), field: _loc(rp.ROLLBACK_TEST_RECEIPT_SCHEMA, "wrong")})
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), field: "not-a-locator"})


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
@pytest.mark.parametrize("field", ["migration_run_context_locator", "clock_attestation_locator"])
def test_common_locators_are_typed(cls: Any, factory: Any, field: str) -> None:
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), field: _loc(rp.ROLLBACK_PRESTATE_RECORD_SCHEMA, "wrong")})
    obj = cls.from_dict(factory())
    with pytest.raises(ClosedValidationError, match=field):
        dataclasses.replace(obj, **{field: factory()[field]})


# --- timestamps and epoch_ms ----------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory", "time_pair"), TIME_CASES)
@pytest.mark.parametrize("delta", [1, -1, 1000, -_EPOCH_MS])
def test_epoch_ms_drift_rejected(cls: Any, factory: Any, time_pair: Any, delta: int) -> None:
    _, epoch_field = time_pair
    with pytest.raises(ClosedValidationError, match=epoch_field):
        cls.from_dict({**factory(), epoch_field: _EPOCH_MS + delta})


@pytest.mark.parametrize(("cls", "factory", "time_pair"), TIME_CASES)
@pytest.mark.parametrize("bad", [True, float(_EPOCH_MS), str(_EPOCH_MS), None])
def test_epoch_ms_type_strict(cls: Any, factory: Any, time_pair: Any, bad: Any) -> None:
    _, epoch_field = time_pair
    with pytest.raises(ClosedValidationError, match=epoch_field):
        cls.from_dict({**factory(), epoch_field: bad})


@pytest.mark.parametrize(("cls", "factory", "time_pair"), TIME_CASES)
def test_epoch_tracks_other_timestamps(cls: Any, factory: Any, time_pair: Any) -> None:
    utc_field, epoch_field = time_pair
    obj = cls.from_dict({**factory(), utc_field: "1970-01-01T00:00:01Z", epoch_field: 1000})
    _expect(getattr(obj, epoch_field) == 1000)


@pytest.mark.parametrize(("cls", "factory", "time_pair"), TIME_CASES)
@pytest.mark.parametrize(
    "bad",
    ["2026-12-01T10:00:00.250001Z", "2026-12-01T10:00:00.250+00:00", "2026-12-01 10:00:00Z", 1, None],
)
def test_bad_timestamps_rejected(cls: Any, factory: Any, time_pair: Any, bad: Any) -> None:
    utc_field, _ = time_pair
    with pytest.raises(ClosedValidationError, match=utc_field):
        cls.from_dict({**factory(), utc_field: bad})


# --- id lists -------------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory", "id_field"), ID_CASES)
@pytest.mark.parametrize(
    ("values", "match"),
    [
        pytest.param(["bp-0001", "bp-0000"], "strictly ascending", id="unsorted"),
        pytest.param(["bp-0000", "bp-0000"], "strictly ascending", id="duplicate"),
        pytest.param([], "at least 1", id="empty"),
        pytest.param(["bp-0000", 1], "expected str", id="non-str"),
        pytest.param([" bp-0000"], "whitespace", id="padded"),
        pytest.param([""], r"\[0\]", id="blank"),
    ],
)
def test_id_lists_rejected(cls: Any, factory: Any, id_field: str, values: Any, match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        cls.from_dict({**factory(), id_field: values})


@pytest.mark.parametrize(("cls", "factory", "id_field"), ID_CASES)
def test_id_lists_must_be_json_arrays_and_normalize_to_tuple(cls: Any, factory: Any, id_field: str) -> None:
    for bad in (tuple(_IDS), "bp-0000", {"bp-0000"}, None):
        with pytest.raises(ClosedValidationError, match=id_field):
            cls.from_dict({**factory(), id_field: bad})
    obj = cls.from_dict(factory())
    _expect(getattr(obj, id_field) == tuple(_IDS))
    direct = dataclasses.replace(obj, **{id_field: list(_IDS)})
    _expect(getattr(direct, id_field) == tuple(_IDS) and direct == obj)
    _expect(cls.from_dict({**factory(), id_field: ["A", "a"]}).to_dict()[id_field] == ["A", "a"])


# --- direct construction and immutability ---------------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_direct_construction_validates_and_is_frozen(cls: Any, factory: Any) -> None:
    obj = cls.from_dict(factory())
    with pytest.raises(dataclasses.FrozenInstanceError):
        obj.rollback_mode = "incident_rollback"
    with pytest.raises(ClosedValidationError, match="integrity"):
        dataclasses.replace(obj, integrity="not-integrity")
    with pytest.raises(ClosedValidationError, match="rollback_mode"):
        dataclasses.replace(obj, rollback_mode="bogus")
    swapped = dataclasses.replace(obj, rollback_mode="incident_rollback")
    _expect(swapped.locator() != obj.locator())
