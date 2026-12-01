"""Contract tests for rollback query logs, toggle results, test receipts and the `rollback_target` subject."""
from __future__ import annotations

import ast
import dataclasses
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import rollback_execution as rx
from smart_ads.contracts import rollback_protocol as rp
from smart_ads.contracts.effects import EffectProof
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.rollback_execution import (
    RollbackQueryEntry,
    RollbackQueryLog,
    RollbackTestReceipt,
    RollbackToggleResult,
    validate_rollback_target_subject,
)
from smart_ads.contracts.scalars import ClosedValidationError
from tests.contract._s14_instances import (
    _digest,
    _expect,
    _loc,
    _sign,
    expect_line_budgets,
    expect_no_asserts,
    expect_pure_contract_module,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/rollback_execution.py"
_RUN = "smart_ads/migration_run_context/v1"
_CLOCK = "smart_ads/clock_attestation/v1"
_READBACK = "smart_ads/consumer_deployment_readback/v1"
_FLAG_CONTRACT = "smart_ads/consumer_feature_flag_contract/v1"
_DELEG = "smart_ads/ibvi_ads_delegation_contract/v1"
_SHA = "c" * 40


def _entry(query_id: str, dispatch: int, **over: Any) -> dict[str, Any]:
    base = {
        "query_id": query_id, "dispatch_epoch_ms": dispatch, "completion_epoch_ms": dispatch + 20,
        "route": "gateway", "latency_ms": 20, "status": "ok", "observed_flag_enabled": True, "boundary_member": False,
    }
    return {**base, **over}


def _entries() -> list[dict[str, Any]]:
    return [
        _entry("bp-0000", 1_000, route="legacy", observed_flag_enabled=False, boundary_member=True),
        _entry("gw-0000", 1_100),
        _entry("lg-0000", 1_200, route="legacy", observed_flag_enabled=False),
    ]


def _log_core(entries: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = _entries() if entries is None else entries
    return {
        "$schema": RollbackQueryLog.SCHEMA,
        "migration_run_context_locator": _loc(_RUN, "run"),
        "rollback_mode": "rollback_test",
        "toggle_event_locator": _loc(rp.ROLLBACK_TOGGLE_EVENT_SCHEMA, "toggle"),
        "entries": items,
        "log_captured_at_utc": "2026-12-01T10:02:00.000000Z",
        "clock_attestation_locator": _loc(_CLOCK, "clock-log"),
        "log_entries_digest": jcs_sha256(items),
    }


def _toggle_core() -> dict[str, Any]:
    return {
        "$schema": RollbackToggleResult.SCHEMA,
        "migration_run_context_locator": _loc(_RUN, "run"),
        "rollback_protocol_locator": _loc(rp.ROLLBACK_TEST_PROTOCOL_SCHEMA, "protocol"),
        "toggle_event_locator": _loc(rp.ROLLBACK_TOGGLE_EVENT_SCHEMA, "toggle"),
        "feature_flag_ack_locator": _loc(rp.FEATURE_FLAG_ACK_RECORD_SCHEMA, "ack"),
        "rollback_drain_locator": _loc(rp.ROLLBACK_DRAIN_RECORD_SCHEMA, "drain"),
        "feature_flag_readback_locator": _loc(rp.FEATURE_FLAG_READBACK_RECORD_SCHEMA, "flag-readback"),
        "consumer_repository": "limaronaldo/hermes-ronaldo",
        "consumer_commit_sha": _SHA,
        "consumer_deployment_readback_locator": _loc(_READBACK, "readback"),
        "consumer_feature_flag_contract_locator": _loc(_FLAG_CONTRACT, "flag"),
        "ibvi_ads_delegation_contract_locator": _loc(_DELEG, "deleg"),
        "flag_key": "ibvi_ads_gateway",
        "routing_target": "/ibvi-ads",
        "final_flag_enabled": False,
        "completed_at_utc": "2026-12-01T10:02:01.000000Z",
        "clock_attestation_locator": _loc(_CLOCK, "clock-toggle"),
    }


def _receipt_core() -> dict[str, Any]:
    locs = {
        name: _loc(schema, name) for name, schema in RollbackTestReceipt._LOCATOR_FIELDS.items()  # type: ignore[misc]
    }
    digests = {name: _digest(name) for name in RollbackTestReceipt._DIGEST_FIELDS}
    return {
        "$schema": RollbackTestReceipt.SCHEMA, **locs, **digests,
        "gateway_success_count": 200, "legacy_success_count": 400, "transition_probe_count": 3,
        "active_dispatch_duration_ms": 60_000, "dispatch_rate_per_second": 10, "transition_duration_ms": 250,
        "final_flag_enabled": False,
        "missing_count": 0, "duplicate_count": 0, "disallowed_route_count": 0, "error_count": 0,
        "completed_at_utc": "2026-12-01T10:03:00Z",
    }


def _subject() -> dict[str, Any]:
    return {
        "subject_kind": "rollback_target",
        "migration_run_context_locator": _loc(_RUN, "run"),
        "shadow_acceptance_locator": _loc(rp.SHADOW_ACCEPTANCE_RECORD_SCHEMA, "acceptance"),
        "rollback_test_protocol_locator": _loc(rp.ROLLBACK_TEST_PROTOCOL_SCHEMA, "protocol"),
        "rollback_prestate_locator": _loc(rp.ROLLBACK_PRESTATE_RECORD_SCHEMA, "prestate"),
        "consumer_deployment_readback_locator": _loc(_READBACK, "readback"),
        "consumer_deployment_readback_digest": _digest("readback"),
        "consumer_feature_flag_contract_locator": _loc(_FLAG_CONTRACT, "flag"),
        "ibvi_ads_delegation_contract_locator": _loc(_DELEG, "deleg"),
        "consumer_repository": "limaronaldo/hermes-ronaldo",
        "consumer_commit_sha": _SHA,
        "routing_target": "/ibvi-ads",
    }


CASES = [
    pytest.param(RollbackQueryLog, _log_core, 7, "SMART-ADS:ROLLBACK-QUERY-LOG:V1\n", id="query-log"),
    pytest.param(RollbackToggleResult, _toggle_core, 16, "SMART-ADS:ROLLBACK-TOGGLE-RESULT:V1\n", id="toggle-result"),
    pytest.param(RollbackTestReceipt, _receipt_core, 29, "SMART-ADS:ROLLBACK-RECEIPT:V1\n", id="receipt"),
]
CLS_CASES = [pytest.param(p.values[0], p.values[1], id=p.id) for p in CASES]


# --- module surface -------------------------------------------------------------------


@pytest.mark.parametrize(("cls", "factory", "count", "prefix"), CASES)
def test_core_keys_closed_and_prefixes(cls: Any, factory: Any, count: int, prefix: str) -> None:
    _expect(cls.CORE_KEYS == frozenset(factory()))
    _expect(len(cls.CORE_KEYS) - 1 == count and cls.KEYS == cls.CORE_KEYS | {"integrity"})
    _expect(cls.P1_DOMAIN_PREFIX == prefix == ADR_P1_DOMAIN_PREFIXES[cls.SCHEMA])
    _expect(cls.__dataclass_params__.frozen and hasattr(cls, "__slots__"))
    _expect({f.name for f in dataclasses.fields(cls)} == (cls.KEYS - {"$schema"}))


def test_entry_and_subject_keys_closed() -> None:
    _expect(RollbackQueryEntry.KEYS == frozenset(_entry("q", 0)) and len(RollbackQueryEntry.KEYS) == 8)
    _expect({f.name for f in dataclasses.fields(RollbackQueryEntry)} == RollbackQueryEntry.KEYS)
    _expect(rx.ROLLBACK_TARGET_SUBJECT_KEYS == frozenset(_subject()) and len(rx.ROLLBACK_TARGET_SUBJECT_KEYS) == 12)
    _expect(rx.ROLLBACK_TARGET_SUBJECT_KIND == "rollback_target")


def test_schemas_reused_from_protocol_module() -> None:
    _expect(RollbackQueryLog.SCHEMA is rp.ROLLBACK_QUERY_LOG_SCHEMA)
    _expect(RollbackToggleResult.SCHEMA is rp.ROLLBACK_TOGGLE_RESULT_SCHEMA)
    _expect(RollbackTestReceipt.SCHEMA is rp.ROLLBACK_TEST_RECEIPT_SCHEMA)
    _expect(RollbackTestReceipt._LOCATOR_FIELDS["rollback_test_effect_proof_locator"] is EffectProof.SCHEMA)
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
    docstrings = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    consts = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and id(n) not in docstrings]
    strings = {value for value in consts if type(value) is str}
    _expect(not any(s.startswith("smart_ads/") or "ibvi-ads" in s or "/" in s for s in strings))
    _expect({value for value in consts if type(value) is int} <= {0, 1})


def test_module_imports_only_pure_layers() -> None:
    expect_pure_contract_module(MODULE_PATH)


def test_module_line_budgets_and_no_plain_asserts() -> None:
    expect_line_budgets(MODULE_PATH, Path(__file__))
    expect_no_asserts(Path(__file__))


# --- round trips, signatures, closed envelopes ----------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    _expect(obj.to_dict() == core and cls.from_dict(obj.to_dict()) == obj)
    _expect(obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core)))


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_signed_round_trip_and_tamper(cls: Any, factory: Any) -> None:
    signed = _sign(factory())
    obj = cls.from_dict(signed, require_signed=True)
    _expect(obj.to_dict() == signed and obj.integrity.is_signed)
    with pytest.raises(ClosedValidationError):
        cls.from_dict(factory(), require_signed=True)
    tampered = {**signed, "integrity": {**signed["integrity"], "content_digest": _digest("other")}}
    with pytest.raises(ClosedValidationError, match="content_digest"):
        cls.from_dict(tampered)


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
        cls.from_dict({**factory(), "$schema": rp.ROLLBACK_PRESTATE_RECORD_SCHEMA})


# --- query entries and query log ------------------------------------------------------


def test_duplicate_query_id_admitted_when_non_decreasing() -> None:
    entries = [_entry("gw-0000", 1_000), _entry("gw-0000", 1_000), _entry("gw-0000", 1_500), _entry("gw-0001", 900)]
    log = RollbackQueryLog.from_dict(_log_core(entries))
    _expect([e.query_id for e in log.entries] == ["gw-0000", "gw-0000", "gw-0000", "gw-0001"])
    _expect(all(type(e) is RollbackQueryEntry for e in log.entries) and type(log.entries) is tuple)


@pytest.mark.parametrize(
    "entries",
    [
        pytest.param([_entry("gw-0001", 1_000), _entry("gw-0000", 1_100)], id="query-id-desc"),
        pytest.param([_entry("gw-0000", 1_500), _entry("gw-0000", 1_000)], id="dispatch-desc"),
        pytest.param([_entry("a", 0), _entry("B", 0)], id="utf8-bytes-order"),
    ],
)
def test_unsorted_entries_rejected(entries: list[dict[str, Any]]) -> None:
    with pytest.raises(ClosedValidationError, match="non-decreasing"):
        RollbackQueryLog.from_dict(_log_core(entries))


def test_entry_count_bounds() -> None:
    with pytest.raises(ClosedValidationError, match="1..1000"):
        RollbackQueryLog.from_dict(_log_core([]))
    at_cap = [_entry(f"q-{i:04d}", i) for i in range(1000)]
    _expect(len(RollbackQueryLog.from_dict(_log_core(at_cap)).entries) == 1000)
    with pytest.raises(ClosedValidationError, match="1..1000"):
        RollbackQueryLog.from_dict(_log_core(at_cap + [_entry("q-9999", 0)]))


def test_log_entries_digest_tamper_rejected() -> None:
    with pytest.raises(ClosedValidationError, match="log_entries_digest"):
        RollbackQueryLog.from_dict({**_log_core(), "log_entries_digest": _digest("forged")})
    reordered = _log_core()
    reordered["log_entries_digest"] = jcs_sha256(list(reversed(reordered["entries"])))
    with pytest.raises(ClosedValidationError, match="recomputed"):
        RollbackQueryLog.from_dict(reordered)
    with pytest.raises(ClosedValidationError, match="log_entries_digest"):
        RollbackQueryLog.from_dict({**_log_core(), "log_entries_digest": "sha256:xyz"})
    swapped = _log_core()
    swapped["entries"] = [*swapped["entries"][:-1], {**swapped["entries"][-1], "status": "error"}]
    with pytest.raises(ClosedValidationError, match="recomputed"):
        RollbackQueryLog.from_dict(swapped)


@pytest.mark.parametrize("key", ["observed_flag_enabled", "boundary_member"])
@pytest.mark.parametrize("value", [1, 0, "true", "false", None, 1.0])
def test_entry_booleans_must_be_exact_bool(key: str, value: Any) -> None:
    with pytest.raises(ClosedValidationError, match=key):
        RollbackQueryEntry.from_dict(_entry("q", 0, **{key: value}))
    for ok in (True, False):
        _expect(getattr(RollbackQueryEntry.from_dict(_entry("q", 0, **{key: ok})), key) is ok)


@pytest.mark.parametrize(
    ("over", "match"),
    [
        pytest.param({"query_id": ""}, "query_id", id="id-empty"),
        pytest.param({"query_id": " q"}, "query_id", id="id-padded"),
        pytest.param({"dispatch_epoch_ms": -1}, "dispatch_epoch_ms", id="dispatch-neg"),
        pytest.param({"dispatch_epoch_ms": True}, "dispatch_epoch_ms", id="dispatch-bool"),
        pytest.param({"completion_epoch_ms": 99}, "must not precede", id="completion-before"),
        pytest.param({"completion_epoch_ms": "120"}, "completion_epoch_ms", id="completion-str"),
        pytest.param({"route": "shadow"}, "route", id="route"),
        pytest.param({"route": "GATEWAY"}, "route", id="route-case"),
        pytest.param({"latency_ms": 19}, "latency_ms", id="latency-short"),
        pytest.param({"latency_ms": 21}, "latency_ms", id="latency-inflated"),
        pytest.param({"latency_ms": 99}, "latency_ms", id="latency-far-inflated"),
        pytest.param({"latency_ms": 0}, "latency_ms", id="latency-zero"),
        pytest.param({"completion_epoch_ms": 150}, "latency_ms", id="completion-moved-latency-stale"),
        pytest.param({"latency_ms": 20.0}, "latency_ms", id="latency-float"),
        pytest.param({"status": "failed"}, "status", id="status"),
        pytest.param({"status": None}, "status", id="status-none"),
    ],
)
def test_entry_field_violations_rejected(over: dict[str, Any], match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        RollbackQueryEntry.from_dict({**_entry("q", 100), **over})


def test_entry_accepted_values_and_closed_keys() -> None:
    for route in ("gateway", "legacy"):
        for status in ("ok", "error", "timeout"):
            _expect(RollbackQueryEntry.from_dict(_entry("q", 0, route=route, status=status)).route == route)
    _expect(RollbackQueryEntry.from_dict(_entry("q", 0, completion_epoch_ms=0, latency_ms=0)).latency_ms == 0)
    _expect(RollbackQueryEntry.from_dict(_entry("q", 0, completion_epoch_ms=99, latency_ms=99)).latency_ms == 99)
    with pytest.raises(ClosedValidationError):
        RollbackQueryEntry.from_dict({**_entry("q", 0), "extra": 1})
    with pytest.raises(ClosedValidationError, match=r"entries\[1\]"):
        RollbackQueryLog.from_dict(_log_core([_entry("a", 0), {**_entry("b", 0), "extra": 1}]))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        pytest.param("rollback_mode", "rollback", id="mode"),
        pytest.param("entries", tuple(_entries()), id="entries-not-array"),
        pytest.param("entries", {"a": 1}, id="entries-mapping"),
        pytest.param("log_captured_at_utc", "2026-12-01T10:02:00.000001Z", id="captured-sub-ms"),
        pytest.param("toggle_event_locator", _loc(_RUN, "x"), id="toggle-type"),
        pytest.param("clock_attestation_locator", _loc(_RUN, "x"), id="clock-type"),
        pytest.param("migration_run_context_locator", _loc(_CLOCK, "x"), id="run-type"),
    ],
)
def test_log_field_violations_rejected(key: str, value: Any) -> None:
    with pytest.raises(ClosedValidationError):
        RollbackQueryLog.from_dict({**_log_core(), key: value})


def test_log_incident_mode_and_direct_construction() -> None:
    _expect(RollbackQueryLog.from_dict({**_log_core(), "rollback_mode": "incident_rollback"}).rollback_mode == "incident_rollback")
    obj = RollbackQueryLog.from_dict(_log_core())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(obj)}
    _expect(RollbackQueryLog(**{**kwargs, "entries": list(obj.entries)}) == obj)
    corrupt = RollbackQueryEntry.from_dict(_entry("zz", 0))
    object.__setattr__(corrupt, "boundary_member", 1)
    with pytest.raises(ClosedValidationError, match="boundary_member"):
        RollbackQueryLog(**{**kwargs, "entries": (*obj.entries, corrupt)})
    with pytest.raises(ClosedValidationError, match="RollbackQueryEntry"):
        RollbackQueryLog(**{**kwargs, "entries": (*obj.entries, "zz")})


# --- toggle result and receipt --------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        pytest.param("final_flag_enabled", True, id="flag-true"),
        pytest.param("final_flag_enabled", 0, id="flag-int"),
        pytest.param("final_flag_enabled", "false", id="flag-str"),
        pytest.param("consumer_repository", "aiconnai/smart-ads", id="repo"),
        pytest.param("consumer_commit_sha", "C" * 40, id="sha-upper"),
        pytest.param("consumer_commit_sha", 7, id="sha-int"),
        pytest.param("routing_target", "/legacy", id="route"),
        pytest.param("flag_key", " flag", id="flag-key"),
        pytest.param("completed_at_utc", "2026-12-01T10:02:01.000500Z", id="completed-sub-ms"),
        pytest.param("rollback_protocol_locator", _loc(_RUN, "x"), id="protocol-type"),
        pytest.param("feature_flag_ack_locator", _loc(rp.ROLLBACK_DRAIN_RECORD_SCHEMA, "x"), id="ack-type"),
        pytest.param("ibvi_ads_delegation_contract_locator", _loc(_RUN, "x"), id="deleg-type"),
    ],
)
def test_toggle_field_violations_rejected(key: str, value: Any) -> None:
    with pytest.raises(ClosedValidationError):
        RollbackToggleResult.from_dict({**_toggle_core(), key: value})


@pytest.mark.parametrize(
    ("key", "value"),
    [
        pytest.param("gateway_success_count", 199, id="gateway-199"),
        pytest.param("gateway_success_count", 200.0, id="gateway-float"),
        pytest.param("legacy_success_count", 401, id="legacy-401"),
        pytest.param("active_dispatch_duration_ms", 60_001, id="dispatch"),
        pytest.param("dispatch_rate_per_second", 11, id="rate-11"),
        pytest.param("dispatch_rate_per_second", 9, id="rate-9"),
        pytest.param("dispatch_rate_per_second", 0, id="rate-zero"),
        pytest.param("dispatch_rate_per_second", True, id="rate-bool"),
        pytest.param("dispatch_rate_per_second", 10.0, id="rate-float"),
        pytest.param("dispatch_rate_per_second", "10", id="rate-str"),
        pytest.param("dispatch_rate_per_second", None, id="rate-none"),
        pytest.param("transition_probe_count", 0, id="probes-zero"),
        pytest.param("transition_probe_count", True, id="probes-bool"),
        pytest.param("transition_duration_ms", 501, id="transition-501"),
        pytest.param("transition_duration_ms", -1, id="transition-neg"),
        pytest.param("missing_count", 1, id="missing"),
        pytest.param("duplicate_count", 1, id="duplicate"),
        pytest.param("disallowed_route_count", 1, id="disallowed"),
        pytest.param("error_count", 1, id="error"),
        pytest.param("error_count", False, id="error-bool"),
        pytest.param("final_flag_enabled", True, id="flag-true"),
        pytest.param("injected_id_set_digest", "sha256:" + "A" * 64, id="digest-upper"),
        pytest.param("rollback_test_effect_proof_locator", _loc(_RUN, "x"), id="effect-proof-type"),
        pytest.param("shadow_acceptance_locator", _loc(_RUN, "x"), id="acceptance-type"),
    ],
)
def test_receipt_field_violations_rejected(key: str, value: Any) -> None:
    with pytest.raises(ClosedValidationError, match=key):
        RollbackTestReceipt.from_dict({**_receipt_core(), key: value})


def test_receipt_dispatch_rate_is_core_key_and_exact() -> None:
    _expect("dispatch_rate_per_second" in RollbackTestReceipt.CORE_KEYS and len(RollbackTestReceipt.CORE_KEYS) == 30)
    obj = RollbackTestReceipt.from_dict(_receipt_core())
    _expect(obj.dispatch_rate_per_second == rp.DISPATCH_RATE_RPS == 10)
    _expect(obj.to_dict()["dispatch_rate_per_second"] == 10)
    missing = {k: v for k, v in _receipt_core().items() if k != "dispatch_rate_per_second"}
    with pytest.raises(ClosedValidationError):
        RollbackTestReceipt.from_dict(missing)
    with pytest.raises(ClosedValidationError, match="dispatch_rate_per_second"):
        dataclasses.replace(obj, dispatch_rate_per_second=True)


def test_receipt_transition_bounds_and_probe_minimum() -> None:
    for value in (0, 500):
        _expect(RollbackTestReceipt.from_dict({**_receipt_core(), "transition_duration_ms": value}).transition_duration_ms == value)
    _expect(RollbackTestReceipt.from_dict({**_receipt_core(), "transition_probe_count": 1}).transition_probe_count == 1)


# --- rollback_target subject ----------------------------------------------------------


def test_subject_accepts_mappings_and_typed_locators() -> None:
    validate_rollback_target_subject(_subject())
    typed = {k: ArtifactLocator.from_dict(v) if isinstance(v, dict) else v for k, v in _subject().items()}
    validate_rollback_target_subject(typed)
    toggle = RollbackToggleResult.from_dict(_sign(_toggle_core()), require_signed=True)
    validate_rollback_target_subject(_subject(), toggle, expected_run_loc=toggle.migration_run_context_locator)


def test_subject_key_set_is_closed() -> None:
    with pytest.raises(ClosedValidationError):
        validate_rollback_target_subject({**_subject(), "tenant_ref": "tenant:t1"})
    for key in _subject():
        broken = _subject()
        del broken[key]
        with pytest.raises(ClosedValidationError):
            validate_rollback_target_subject(broken)
    with pytest.raises(ClosedValidationError):
        validate_rollback_target_subject([_subject()])  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("key", "value", "match"),
    [
        pytest.param("subject_kind", "shadow_target", "subject_kind", id="kind"),
        pytest.param("subject_kind", "incident_rollback_target", "subject_kind", id="kind-incident"),
        pytest.param("consumer_deployment_readback_digest", _digest("other"), "content_digest", id="readback-digest"),
        pytest.param("consumer_deployment_readback_digest", "sha256:xyz", "readback_digest", id="digest-shape"),
        pytest.param("consumer_repository", "aiconnai/smart-ads", "consumer_repository", id="repo"),
        pytest.param("consumer_commit_sha", "c" * 39, "consumer_commit_sha", id="sha"),
        pytest.param("routing_target", "/legacy", "routing_target", id="route"),
        pytest.param("shadow_acceptance_locator", _loc(_RUN, "x"), "shadow_acceptance_locator", id="acceptance-type"),
        pytest.param("rollback_prestate_locator", _loc(_RUN, "x"), "rollback_prestate_locator", id="prestate-type"),
        pytest.param("rollback_test_protocol_locator", "loc", "rollback_test_protocol_locator", id="protocol-str"),
    ],
)
def test_subject_field_violations_rejected(key: str, value: Any, match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        validate_rollback_target_subject({**_subject(), key: value})


@pytest.mark.parametrize(
    ("toggle_key", "value", "match"),
    [
        pytest.param("migration_run_context_locator", _loc(_RUN, "run-2"), "migration_run_context_locator", id="run"),
        pytest.param("rollback_protocol_locator", _loc(rp.ROLLBACK_TEST_PROTOCOL_SCHEMA, "p2"), "rollback_test_protocol", id="protocol"),
        pytest.param("consumer_deployment_readback_locator", _loc(_READBACK, "r2"), "readback_locator", id="readback"),
        pytest.param("consumer_feature_flag_contract_locator", _loc(_FLAG_CONTRACT, "f2"), "feature_flag_contract", id="flag"),
        pytest.param("ibvi_ads_delegation_contract_locator", _loc(_DELEG, "d2"), "delegation_contract", id="deleg"),
        pytest.param("consumer_commit_sha", "d" * 40, "consumer_commit_sha", id="sha"),
    ],
)
def test_subject_toggle_result_mismatch_rejected(toggle_key: str, value: Any, match: str) -> None:
    toggle = RollbackToggleResult.from_dict({**_toggle_core(), toggle_key: value})
    with pytest.raises(ClosedValidationError, match=match):
        validate_rollback_target_subject(_subject(), toggle)


def test_subject_expected_run_and_toggle_type_enforced() -> None:
    other_run = ArtifactLocator.from_dict(_loc(_RUN, "run-2"))
    with pytest.raises(ClosedValidationError, match="expected_run_loc"):
        validate_rollback_target_subject(_subject(), expected_run_loc=other_run)
    with pytest.raises(ClosedValidationError):
        validate_rollback_target_subject(_subject(), expected_run_loc=ArtifactLocator.from_dict(_loc(_CLOCK, "c")))
    with pytest.raises(ClosedValidationError, match="RollbackToggleResult"):
        validate_rollback_target_subject(_subject(), _toggle_core())  # type: ignore[arg-type]
    toggle = RollbackToggleResult.from_dict(_toggle_core())
    object.__setattr__(toggle, "routing_target", "/legacy")
    with pytest.raises(ClosedValidationError, match="routing_target"):
        validate_rollback_target_subject(_subject(), toggle)
