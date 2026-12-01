"""Contract tests for rollback pre-state records, rollback test protocols, and shared rollback helpers."""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import activation_reconciliation, consumer, shadow_proof_set
from smart_ads.contracts import rollback_protocol as rp
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.rollback_protocol import (
    PrestateFlagProbe,
    PrestateHealthProbe,
    RollbackPrestateRecord,
    RollbackTestProtocol,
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

MODULE_PATH = Path(__file__).resolve().parents[2] / "src/smart_ads/contracts/rollback_protocol.py"
_RUN = "smart_ads/migration_run_context/v1"
_CLOCK = "smart_ads/clock_attestation/v1"
_GATEWAY_IDS = [f"gw-{i:04d}" for i in range(200)]
_BOUNDARY_IDS = [f"bp-{i:04d}" for i in range(10)]
_LEGACY_IDS = [f"lg-{i:04d}" for i in range(400)]


def _flag_probe() -> dict[str, Any]:
    return {
        "flag_key": "ibvi_ads_gateway",
        "observed_enabled": True,
        "routing_target": "/ibvi-ads",
        "probed_at_utc": "2026-12-01T09:59:59.500000Z",
        "probe_clock_attestation_locator": _loc(_CLOCK, "clock-flag"),
    }


def _health_probe() -> dict[str, Any]:
    return {
        "probe_target": "legacy_fallback",
        "healthy": True,
        "http_status": 200,
        "probe_latency_ms": 42,
        "probed_at_utc": "2026-12-01T09:59:59.750000Z",
        "probe_clock_attestation_locator": _loc(_CLOCK, "clock-health"),
    }


def _prestate_core() -> dict[str, Any]:
    return {
        "$schema": RollbackPrestateRecord.SCHEMA,
        "migration_run_context_locator": _loc(_RUN, "run"),
        "rollback_mode": "rollback_test",
        "consumer_repository": "limaronaldo/hermes-ronaldo",
        "consumer_commit_sha": "c" * 40,
        "consumer_deployment_readback_locator": _loc("smart_ads/consumer_deployment_readback/v1", "readback"),
        "consumer_deployment_readback_digest": _digest("readback-body"),
        "consumer_feature_flag_contract_locator": _loc("smart_ads/consumer_feature_flag_contract/v1", "flag"),
        "ibvi_ads_delegation_contract_locator": _loc("smart_ads/ibvi_ads_delegation_contract/v1", "deleg"),
        "routing_target": "/ibvi-ads",
        "flag_readback_probe": _flag_probe(),
        "fallback_health_probe": _health_probe(),
        "recorded_at_utc": "2026-12-01T10:00:00.000000Z",
        "clock_attestation_locator": _loc(_CLOCK, "clock-record"),
    }


def _protocol_core() -> dict[str, Any]:
    return {
        "$schema": RollbackTestProtocol.SCHEMA,
        "migration_run_context_locator": _loc(_RUN, "run"),
        "protocol_id": "rollback-protocol-001",
        "prestate_record_locator": _loc(RollbackPrestateRecord.SCHEMA, "prestate"),
        "flag_key": "ibvi_ads_gateway",
        "routing_target": "/ibvi-ads",
        "gateway_query_count": 200,
        "legacy_query_count": 400,
        "expected_active_dispatch_ms": 60_000,
        "expected_rate_per_second": 10,
        "max_transition_duration_ms": 500,
        "gateway_query_ids": list(_GATEWAY_IDS),
        "boundary_probe_ids": list(_BOUNDARY_IDS),
        "legacy_query_ids": list(_LEGACY_IDS),
        "precommitted_query_ids": sorted(_GATEWAY_IDS + _BOUNDARY_IDS + _LEGACY_IDS),
        "issued_at_utc": "2026-12-01T10:00:01Z",
        "valid_until_utc": "2026-12-01T11:00:00.000000Z",
    }


CASES = [
    pytest.param(RollbackPrestateRecord, _prestate_core, 13, id="prestate"),
    pytest.param(RollbackTestProtocol, _protocol_core, 16, id="protocol"),
]
CLS_CASES = [pytest.param(p.values[0], p.values[1], id=p.id) for p in CASES]


# --- constants and class surface ------------------------------------------------------


def test_schema_constants_match_adr_prefixes() -> None:
    _expect(len(rp.ROLLBACK_SCHEMAS) == len(set(rp.ROLLBACK_SCHEMAS)) == 9)
    for schema in rp.ROLLBACK_SCHEMAS:
        _expect(schema in ADR_P1_DOMAIN_PREFIXES)
    _expect(rp.ROLLBACK_TOGGLE_EVENT_SCHEMA == "smart_ads/rollback_toggle_event/v1")
    _expect(rp.ROLLBACK_TEST_RECEIPT_SCHEMA == "smart_ads/rollback_test_receipt/v1")
    for cls, prefix in (
        (RollbackPrestateRecord, "SMART-ADS:ROLLBACK-PRESTATE:V1\n"),
        (RollbackTestProtocol, "SMART-ADS:ROLLBACK-PROTOCOL:V1\n"),
    ):
        _expect(cls.P1_DOMAIN_PREFIX == prefix == ADR_P1_DOMAIN_PREFIXES[cls.SCHEMA])


def test_cross_schema_constants_are_reexported_not_duplicated() -> None:
    _expect(rp.CLOCK_ATTESTATION_SCHEMA is consumer._CLOCK_ATTESTATION_SCHEMA)
    _expect(rp.IBVI_ADS_DELEGATION_CONTRACT_SCHEMA is consumer.IbviAdsDelegationContract.SCHEMA)
    _expect(rp.CONSUMER_DEPLOYMENT_READBACK_SCHEMA is shadow_proof_set.CONSUMER_DEPLOYMENT_READBACK_SCHEMA)
    _expect(rp.CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA is shadow_proof_set.CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA)
    _expect(rp.SHADOW_ACCEPTANCE_RECORD_SCHEMA is shadow_proof_set.ShadowAcceptanceRecord.SCHEMA)
    _expect(rp.SHADOW_ROUTING_TARGET == "/ibvi-ads")
    _expect(rp.CONSUMER_REPOSITORY is activation_reconciliation.CONSUMER_REPOSITORY)
    _expect(rp.IBVI_ADS_DELEGATION_CONTRACT_SCHEMA == "smart_ads/ibvi_ads_delegation_contract/v1")
    _expect(rp.CLOCK_ATTESTATION_SCHEMA == _CLOCK)


def test_protocol_constants() -> None:
    _expect(rp.ROLLBACK_MODES == frozenset({"rollback_test", "incident_rollback"}))
    _expect((rp.GATEWAY_QUERY_COUNT, rp.LEGACY_QUERY_COUNT) == (200, 400))
    _expect((rp.ACTIVE_DISPATCH_MS, rp.DISPATCH_RATE_RPS, rp.MAX_TRANSITION_DURATION_MS) == (60_000, 10, 500))
    _expect((rp.MAX_LOG_ENTRIES, rp.MIN_DISPATCH_GAP_MS, rp.MAX_DISPATCH_GAP_MS) == (1000, 50, 150))


@pytest.mark.parametrize(("cls", "factory", "count"), CASES)
def test_core_keys_are_closed(cls: Any, factory: Any, count: int) -> None:
    _expect(cls.CORE_KEYS == frozenset(factory()))
    _expect(cls.KEYS == cls.CORE_KEYS | {"integrity"})
    _expect(len(cls.CORE_KEYS) - 1 == count)
    _expect(cls.__dataclass_params__.frozen and hasattr(cls, "__slots__"))
    _expect({f.name for f in dataclasses.fields(cls)} == (cls.KEYS - {"$schema"}))


def test_probe_keys_are_closed() -> None:
    _expect(PrestateFlagProbe.KEYS == frozenset(_flag_probe()) and len(PrestateFlagProbe.KEYS) == 5)
    _expect(PrestateHealthProbe.KEYS == frozenset(_health_probe()) and len(PrestateHealthProbe.KEYS) == 6)
    for cls in (PrestateFlagProbe, PrestateHealthProbe):
        _expect("evidence_digest" not in cls.KEYS)
        _expect({f.name for f in dataclasses.fields(cls)} == cls.KEYS)


def test_module_imports_only_pure_layers() -> None:
    expect_pure_contract_module(MODULE_PATH)


def test_module_line_budgets_and_no_plain_asserts() -> None:
    expect_line_budgets(MODULE_PATH, Path(__file__))
    expect_no_asserts(Path(__file__))
    shared = Path(__file__).with_name("_s14_instances.py")
    expect_line_budgets(shared, max_lines=160)
    expect_no_asserts(shared)


# --- shared helpers -------------------------------------------------------------------


def test_require_rollback_mode() -> None:
    for mode in ("rollback_test", "incident_rollback"):
        _expect(rp.require_rollback_mode(mode, field_name="m") == mode)
    for bad in ("rollback", "", None, 1, b"rollback_test"):
        with pytest.raises(ClosedValidationError, match="m"):
            rp.require_rollback_mode(bad, field_name="m")


def test_require_literal_false() -> None:
    _expect(rp.require_literal_false(False, field_name="f") is False)
    for bad in (True, 0, "false", None, 0.0):
        with pytest.raises(ClosedValidationError, match="literal false"):
            rp.require_literal_false(bad, field_name="f")


def test_utc_iso_to_epoch_ms() -> None:
    _expect(rp.utc_iso_to_epoch_ms("1970-01-01T00:00:01Z", field_name="t") == 1000)
    _expect(rp.utc_iso_to_epoch_ms("1970-01-01T00:00:00.250000Z", field_name="t") == 250)
    with pytest.raises(ClosedValidationError, match="whole-millisecond"):
        rp.utc_iso_to_epoch_ms("1970-01-01T00:00:00.000001Z", field_name="t")
    for bad in ("1970-01-01 00:00:00Z", 0, None):
        with pytest.raises(ClosedValidationError):
            rp.utc_iso_to_epoch_ms(bad, field_name="t")


def test_sorted_unique_ids_accepts_sorted_tuple_or_list() -> None:
    _expect(rp.sorted_unique_ids(["a", "b", "c"], field_name="ids") == ("a", "b", "c"))
    _expect(rp.sorted_unique_ids(("A", "a"), field_name="ids", exact_len=2) == ("A", "a"))
    _expect(rp.sorted_unique_ids([], field_name="ids", min_len=0) == ())


@pytest.mark.parametrize(
    ("values", "kwargs", "match"),
    [
        pytest.param(["b", "a"], {}, "strictly ascending", id="unsorted"),
        pytest.param(["a", "a"], {}, "strictly ascending", id="duplicate"),
        pytest.param(["a", "b"], {"exact_len": 3}, "exactly 3", id="exact-len"),
        pytest.param([], {}, "at least 1", id="empty"),
        pytest.param(["a"], {"min_len": 2}, "at least 2", id="min-len"),
        pytest.param("ab", {}, "list or tuple", id="str"),
        pytest.param({"a"}, {}, "list or tuple", id="set"),
        pytest.param(["a", 1], {}, "expected str", id="non-str"),
        pytest.param([" a"], {}, "whitespace", id="padded"),
        pytest.param([""], {}, r"ids\[0\]", id="blank"),
    ],
)
def test_sorted_unique_ids_rejects(values: Any, kwargs: dict[str, Any], match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        rp.sorted_unique_ids(values, field_name="ids", **kwargs)


def test_shared_helpers_exported_from_single_source() -> None:
    for name in ("ROLLBACK_MODES", "require_literal_true", "require_sha256", "sort_key_utf8"):
        _expect(name in rp.__all__, f"{name} missing from rollback_protocol.__all__")
    _expect(rp.require_literal_true is activation_reconciliation.require_literal_true)
    _expect(rp.require_sha256 is activation_reconciliation.require_sha256)
    _expect(rp.sort_key_utf8("\u00e9") == b"\xc3\xa9")
    _expect(sorted(["\u00e9", "a", "B"], key=rp.sort_key_utf8) == ["B", "a", "\u00e9"])


def test_first_parse_error_is_deterministic() -> None:
    bad = {**_prestate_core(), "migration_run_context_locator": "x", "clock_attestation_locator": "y"}
    with pytest.raises(ClosedValidationError, match="clock_attestation_locator") as excinfo:
        RollbackPrestateRecord.from_dict(bad)
    _expect("migration_run_context_locator" not in str(excinfo.value), "keys must be parsed in sorted order")


def test_jcs_id_set_digest() -> None:
    ids = ("a", "b")
    _expect(rp.jcs_id_set_digest(ids) == jcs_sha256(["a", "b"]))
    _expect(rp.jcs_id_set_digest(ids) != rp.jcs_id_set_digest(("b", "a")))


# --- round trips, locator, signatures, closed keys ------------------------------------


@pytest.mark.parametrize(("cls", "factory"), CLS_CASES)
def test_unsigned_round_trip_and_locator(cls: Any, factory: Any) -> None:
    core = factory()
    obj = cls.from_dict(core)
    _expect(obj.to_dict() == core)
    _expect(obj.locator() == ArtifactLocator.for_canonical_bytes(cls.SCHEMA, canonicalize_jcs(core)))
    _expect(cls.from_dict(obj.to_dict()) == obj)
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
def test_extra_missing_and_schema_keys_rejected(cls: Any, factory: Any) -> None:
    with pytest.raises(ClosedValidationError):
        cls.from_dict({**factory(), "extra": 1})
    for key in factory():
        core = factory()
        del core[key]
        with pytest.raises(ClosedValidationError):
            cls.from_dict(core)
    with pytest.raises(ClosedValidationError, match="schema"):
        cls.from_dict({**factory(), "$schema": "smart_ads/rollback_test_receipt/v1"})
    with pytest.raises(ClosedValidationError):
        cls.from_dict([factory()])


@pytest.mark.parametrize("legacy_key", ["legacy_fallback_healthy", "gateway_flag_enabled"])
def test_prestate_legacy_flat_booleans_rejected(legacy_key: str) -> None:
    with pytest.raises(ClosedValidationError):
        RollbackPrestateRecord.from_dict({**_prestate_core(), legacy_key: True})
    core = _prestate_core()
    del core["fallback_health_probe" if legacy_key == "legacy_fallback_healthy" else "flag_readback_probe"]
    with pytest.raises(ClosedValidationError):
        RollbackPrestateRecord.from_dict({**core, legacy_key: True})


@pytest.mark.parametrize("probe", ["flag_readback_probe", "fallback_health_probe"])
def test_probe_bare_evidence_digest_and_missing_keys_rejected(probe: str) -> None:
    core = _prestate_core()
    with pytest.raises(ClosedValidationError, match=probe):
        RollbackPrestateRecord.from_dict({**core, probe: {**core[probe], "evidence_digest": _digest("e")}})
    for key in core[probe]:
        broken = dict(core[probe])
        del broken[key]
        with pytest.raises(ClosedValidationError):
            RollbackPrestateRecord.from_dict({**core, probe: broken})


# --- probe and pre-state field rules --------------------------------------------------


@pytest.mark.parametrize(
    ("probe", "key", "value"),
    [
        pytest.param("flag_readback_probe", "observed_enabled", False, id="flag-disabled"),
        pytest.param("flag_readback_probe", "observed_enabled", 1, id="flag-int-true"),
        pytest.param("flag_readback_probe", "observed_enabled", "true", id="flag-str-true"),
        pytest.param("flag_readback_probe", "routing_target", "/legacy", id="flag-route"),
        pytest.param("flag_readback_probe", "flag_key", " flag", id="flag-key-padded"),
        pytest.param("flag_readback_probe", "flag_key", 7, id="flag-key-int"),
        pytest.param("flag_readback_probe", "probed_at_utc", "2026-12-01", id="flag-time"),
        pytest.param("flag_readback_probe", "probe_clock_attestation_locator", _loc(_RUN, "x"), id="flag-clock-type"),
        pytest.param("fallback_health_probe", "probe_target", "gateway", id="health-target"),
        pytest.param("fallback_health_probe", "healthy", False, id="health-false"),
        pytest.param("fallback_health_probe", "healthy", 1, id="health-int"),
        pytest.param("fallback_health_probe", "http_status", 201, id="health-201"),
        pytest.param("fallback_health_probe", "http_status", True, id="health-bool"),
        pytest.param("fallback_health_probe", "http_status", "200", id="health-str"),
        pytest.param("fallback_health_probe", "probe_latency_ms", -1, id="health-neg-latency"),
        pytest.param("fallback_health_probe", "probe_latency_ms", 1.5, id="health-float-latency"),
        pytest.param("fallback_health_probe", "probe_clock_attestation_locator", _loc(_RUN, "x"), id="health-clock"),
    ],
)
def test_probe_field_violations_rejected(probe: str, key: str, value: Any) -> None:
    core = _prestate_core()
    with pytest.raises(ClosedValidationError):
        RollbackPrestateRecord.from_dict({**core, probe: {**core[probe], key: value}})


@pytest.mark.parametrize(
    ("key", "value"),
    [
        pytest.param("rollback_mode", "rollback", id="mode"),
        pytest.param("rollback_mode", None, id="mode-none"),
        pytest.param("consumer_repository", "aiconnai/smart-ads", id="repo"),
        pytest.param("consumer_commit_sha", "C" * 40, id="sha-upper"),
        pytest.param("consumer_commit_sha", "c" * 39, id="sha-short"),
        pytest.param("consumer_deployment_readback_digest", "sha256:xyz", id="digest"),
        pytest.param("routing_target", "/legacy", id="route"),
        pytest.param("recorded_at_utc", "2026-12-01T10:00:00+00:00", id="recorded-format"),
        pytest.param("clock_attestation_locator", _loc(_RUN, "x"), id="clock-type"),
        pytest.param("migration_run_context_locator", _loc(_CLOCK, "x"), id="run-type"),
        pytest.param("consumer_deployment_readback_locator", _loc(_RUN, "x"), id="readback-type"),
        pytest.param("consumer_feature_flag_contract_locator", _loc(_RUN, "x"), id="flag-contract-type"),
        pytest.param("ibvi_ads_delegation_contract_locator", _loc(_RUN, "x"), id="deleg-type"),
        pytest.param("flag_readback_probe", "probe", id="probe-not-mapping"),
    ],
)
def test_prestate_field_violations_rejected(key: str, value: Any) -> None:
    with pytest.raises(ClosedValidationError):
        RollbackPrestateRecord.from_dict({**_prestate_core(), key: value})


def test_prestate_incident_mode_accepted() -> None:
    obj = RollbackPrestateRecord.from_dict({**_prestate_core(), "rollback_mode": "incident_rollback"})
    _expect(obj.rollback_mode == "incident_rollback")


@pytest.mark.parametrize("probe", ["flag_readback_probe", "fallback_health_probe"])
def test_prestate_probe_after_record_rejected(probe: str) -> None:
    core = _prestate_core()
    late = {**core[probe], "probed_at_utc": "2026-12-01T10:00:00.000001Z"}
    with pytest.raises(ClosedValidationError, match="must not be after recorded_at_utc"):
        RollbackPrestateRecord.from_dict({**core, probe: late})
    same = {**core[probe], "probed_at_utc": core["recorded_at_utc"]}
    _expect(RollbackPrestateRecord.from_dict({**core, probe: same}).to_dict()[probe] == same)


def test_prestate_direct_construction_requires_typed_probes() -> None:
    obj = RollbackPrestateRecord.from_dict(_prestate_core())
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(obj)}
    with pytest.raises(ClosedValidationError, match="expected PrestateFlagProbe"):
        RollbackPrestateRecord(**{**kwargs, "flag_readback_probe": _flag_probe()})
    with pytest.raises(ClosedValidationError, match="expected PrestateHealthProbe"):
        RollbackPrestateRecord(**{**kwargs, "fallback_health_probe": obj.flag_readback_probe})
    with pytest.raises(ClosedValidationError, match="expected ArtifactLocator"):
        RollbackPrestateRecord(**{**kwargs, "clock_attestation_locator": _loc(_CLOCK, "c")})
    corrupt = PrestateFlagProbe.from_dict(_flag_probe())
    object.__setattr__(corrupt, "routing_target", "/legacy")
    with pytest.raises(ClosedValidationError, match="routing_target"):
        RollbackPrestateRecord(**{**kwargs, "flag_readback_probe": corrupt})


def test_probes_round_trip_standalone() -> None:
    for cls, factory in ((PrestateFlagProbe, _flag_probe), (PrestateHealthProbe, _health_probe)):
        probe = cls.from_dict(factory())
        _expect(probe.to_dict() == factory())
        with pytest.raises(ClosedValidationError):
            cls.from_dict({**factory(), "evidence_digest": _digest("e")})


# --- rollback test protocol rules -----------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        pytest.param("gateway_query_count", 199, id="gateway-count"),
        pytest.param("legacy_query_count", 401, id="legacy-count"),
        pytest.param("expected_active_dispatch_ms", 59_999, id="dispatch-ms"),
        pytest.param("expected_rate_per_second", 11, id="rate"),
        pytest.param("expected_rate_per_second", 10.0, id="rate-float"),
        pytest.param("max_transition_duration_ms", 501, id="transition"),
        pytest.param("max_transition_duration_ms", "500", id="transition-str"),
        pytest.param("gateway_query_count", True, id="count-bool"),
        pytest.param("routing_target", "/legacy", id="route"),
        pytest.param("protocol_id", "", id="protocol-id"),
        pytest.param("flag_key", "flag\n", id="flag-key-control"),
        pytest.param("prestate_record_locator", _loc(_RUN, "x"), id="prestate-type"),
        pytest.param("migration_run_context_locator", _loc(_CLOCK, "x"), id="run-type"),
        pytest.param("issued_at_utc", "2026-12-01T11:00:00Z", id="issued-eq-valid"),
        pytest.param("valid_until_utc", "2026-12-01T09:00:00Z", id="valid-before-issued"),
        pytest.param("gateway_query_ids", tuple(_GATEWAY_IDS), id="ids-not-json-array"),
    ],
)
def test_protocol_field_violations_rejected(key: str, value: Any) -> None:
    with pytest.raises(ClosedValidationError):
        RollbackTestProtocol.from_dict({**_protocol_core(), key: value})


@pytest.mark.parametrize(
    ("key", "ids", "match"),
    [
        pytest.param("gateway_query_ids", _GATEWAY_IDS[:199], "exactly 200", id="gateway-199"),
        pytest.param("gateway_query_ids", _GATEWAY_IDS + ["gw-0200"], "exactly 200", id="gateway-201"),
        pytest.param("legacy_query_ids", _LEGACY_IDS[:399], "exactly 400", id="legacy-399"),
        pytest.param("boundary_probe_ids", [], "at least 1", id="boundary-empty"),
        pytest.param("gateway_query_ids", list(reversed(_GATEWAY_IDS)), "ascending", id="gateway-unsorted"),
        pytest.param("legacy_query_ids", ["lg-0000"] + _LEGACY_IDS[:399], "ascending", id="legacy-dup"),
    ],
)
def test_protocol_query_id_shapes_rejected(key: str, ids: list[str], match: str) -> None:
    with pytest.raises(ClosedValidationError, match=match):
        RollbackTestProtocol.from_dict({**_protocol_core(), key: ids})


def test_protocol_non_disjoint_query_ids_rejected() -> None:
    boundary = sorted(_BOUNDARY_IDS[1:] + ["gw-0000"])
    union = sorted(set(_GATEWAY_IDS) | set(boundary) | set(_LEGACY_IDS))
    core = {**_protocol_core(), "boundary_probe_ids": boundary, "precommitted_query_ids": union}
    with pytest.raises(ClosedValidationError, match="pairwise disjoint"):
        RollbackTestProtocol.from_dict(core)
    legacy = sorted(_LEGACY_IDS[1:] + ["bp-0000"])
    union = sorted(set(_GATEWAY_IDS) | set(_BOUNDARY_IDS) | set(legacy))
    core = {**_protocol_core(), "legacy_query_ids": legacy, "precommitted_query_ids": union}
    with pytest.raises(ClosedValidationError, match="pairwise disjoint"):
        RollbackTestProtocol.from_dict(core)


@pytest.mark.parametrize(
    "precommitted",
    [
        pytest.param(sorted(_GATEWAY_IDS + _LEGACY_IDS), id="missing-boundary"),
        pytest.param(sorted(_GATEWAY_IDS + _BOUNDARY_IDS + _LEGACY_IDS + ["zz-extra"]), id="extra-id"),
        pytest.param(sorted(_GATEWAY_IDS + _BOUNDARY_IDS[1:] + _LEGACY_IDS + ["bp-9999"]), id="swapped-id"),
    ],
)
def test_protocol_precommitted_must_equal_union(precommitted: list[str]) -> None:
    with pytest.raises(ClosedValidationError, match="sorted union"):
        RollbackTestProtocol.from_dict({**_protocol_core(), "precommitted_query_ids": precommitted})


def test_protocol_precommitted_unsorted_rejected() -> None:
    unsorted = _GATEWAY_IDS + _BOUNDARY_IDS + _LEGACY_IDS
    with pytest.raises(ClosedValidationError, match="ascending"):
        RollbackTestProtocol.from_dict({**_protocol_core(), "precommitted_query_ids": unsorted})


def test_protocol_log_entry_ceiling() -> None:
    at_cap = [f"bp-{i:04d}" for i in range(400)]
    core = {
        **_protocol_core(), "boundary_probe_ids": at_cap,
        "precommitted_query_ids": sorted(_GATEWAY_IDS + at_cap + _LEGACY_IDS),
    }
    _expect(len(RollbackTestProtocol.from_dict(core).precommitted_query_ids) == 1000)
    over = [f"bp-{i:04d}" for i in range(401)]
    core = {**core, "boundary_probe_ids": over, "precommitted_query_ids": sorted(_GATEWAY_IDS + over + _LEGACY_IDS)}
    with pytest.raises(ClosedValidationError, match="at most 1000"):
        RollbackTestProtocol.from_dict(core)


def test_protocol_id_tuples_normalised_and_digestible() -> None:
    obj = RollbackTestProtocol.from_dict(_protocol_core())
    for name in ("gateway_query_ids", "boundary_probe_ids", "legacy_query_ids", "precommitted_query_ids"):
        _expect(type(getattr(obj, name)) is tuple)
    _expect(rp.jcs_id_set_digest(obj.precommitted_query_ids) == jcs_sha256(_protocol_core()["precommitted_query_ids"]))
    kwargs = {f.name: getattr(obj, f.name) for f in dataclasses.fields(obj)}
    rebuilt = RollbackTestProtocol(**{**kwargs, "gateway_query_ids": list(obj.gateway_query_ids)})
    _expect(type(rebuilt.gateway_query_ids) is tuple and rebuilt == obj)
