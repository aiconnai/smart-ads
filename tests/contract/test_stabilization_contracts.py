"""Contract tests for stabilization_hour_bucket/v1 and stabilization_period_completion_record/v1 (S16 Wave 1A)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import (
    ADR_P1_DOMAIN_PREFIXES,
    ClosedValidationError,
    FlagRoutingObservation,
    MonitorHeartbeat,
    STABILIZATION_BUCKET_COUNT,
    STABILIZATION_HOUR_BUCKET_SCHEMA,
    STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA,
    StabilizationHourBucket,
    StabilizationPeriodCompletionRecord,
    compute_stabilization_bucket_window,
    compute_stabilization_coverage_end_utc,
    is_error_rate_below_slo,
)
from tests.contract._s14_instances import _integrity, _loc, _sign
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts, expect_pure_contract_module

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CUTOVER_TS = "2026-12-01T10:15:30.123456Z"
_SHA_A = "sha256:" + "a" * 64
_SHA_B = "sha256:" + "b" * 64


def _bucket_evidence(clk: dict[str, Any], start: str, mid: str, *, healthy: bool) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    evidence = [
        {"source_ref": "source:conductor-runtime", "observed_flag_key": "smart_ads_live_read_enabled",
         "observed_flag_enabled": True, "observed_routing_target": "/ibvi-ads", "observed_at_utc": start,
         "clock_attestation_locator": clk},
        {"source_ref": "source:hermes-edge-readback", "observed_flag_key": "smart_ads_live_read_enabled",
         "observed_flag_enabled": True, "observed_routing_target": "/ibvi-ads", "observed_at_utc": mid,
         "clock_attestation_locator": clk},
    ]
    heartbeat = {"monitor_ref": "monitor:synthetic-health", "healthy": healthy,
                 "status_code": "healthy" if healthy else "unhealthy", "heartbeat_at_utc": mid,
                 "clock_attestation_locator": clk}
    return evidence, heartbeat


def _bucket_core(idx: int = 0, *, healthy: bool = True, err: int = 0, gw: int = 100_000) -> dict[str, Any]:
    start, end = compute_stabilization_bucket_window(_CUTOVER_TS, idx)
    mid = start.replace(".123456Z", ".623456Z")
    clk = _loc("smart_ads/clock_attestation/v1", tag=f"clk-{idx}")
    cut_loc = _loc("smart_ads/cutover_execution_result/v1", tag="cut")
    evidence, heartbeat = _bucket_evidence(clk, start, mid, healthy=healthy)
    return {
        "$schema": STABILIZATION_HOUR_BUCKET_SCHEMA,
        "bucket_id": f"stab-bucket-{idx:03d}",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "cutover_execution_result_locator": cut_loc,
        "cutover_execution_result_digest": cut_loc["content_digest"],
        "tripartite_cutover_digest": _SHA_A,
        "consumer_feature_flag_contract_locator": _loc("smart_ads/consumer_feature_flag_contract/v1", tag="ff"),
        "ibvi_ads_delegation_contract_locator": _loc("smart_ads/ibvi_ads_delegation_contract/v1", tag="dg"),
        "flag_key": "smart_ads_live_read_enabled",
        "routing_target": "/ibvi-ads",
        "effective_cutover_at_utc": _CUTOVER_TS,
        "bucket_index": idx,
        "bucket_start_at_utc": start,
        "bucket_end_at_utc": end,
        "gateway_query_count": gw,
        "error_count": err,
        "slo_max_error_rate_ppm": 10,
        "expected_baseline_query_count": 90_000,
        "baseline_source_ref": "baseline:hourly-profile",
        "telemetry_source_ref": "telemetry:prom-gateway",
        "flag_routing_evidence": evidence,
        "monitor_heartbeat": heartbeat,
        "slo_met": bool(healthy and gw > 0 and err * 100_000 < gw),
        "evaluated_at_utc": end,
        "clock_attestation_locator": clk,
    }


def _completion_core() -> dict[str, Any]:
    cut_loc = _loc("smart_ads/cutover_execution_result/v1", tag="cut")
    end = compute_stabilization_coverage_end_utc(_CUTOVER_TS)
    buckets = [_loc(STABILIZATION_HOUR_BUCKET_SCHEMA, tag=f"b-{i:03d}") for i in range(STABILIZATION_BUCKET_COUNT)]
    return {
        "$schema": STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA,
        "completion_id": "stab-comp-01",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "cutover_effect_proof_locator": _loc("smart_ads/effect_proof/v1", tag="cep"),
        "cutover_execution_result_locator": cut_loc,
        "cutover_execution_result_digest": cut_loc["content_digest"],
        "tripartite_cutover_digest": _SHA_A,
        "consumer_feature_flag_contract_locator": _loc("smart_ads/consumer_feature_flag_contract/v1", tag="ff"),
        "ibvi_ads_delegation_contract_locator": _loc("smart_ads/ibvi_ads_delegation_contract/v1", tag="dg"),
        "flag_key": "smart_ads_live_read_enabled",
        "routing_target": "/ibvi-ads",
        "effective_cutover_at_utc": _CUTOVER_TS,
        "coverage_start_at_utc": _CUTOVER_TS,
        "coverage_end_at_utc": end,
        "bucket_locators": buckets,
        "bucket_count": STABILIZATION_BUCKET_COUNT,
        "gap_count": 0,
        "completed_at_utc": end,
        "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-comp"),
    }


def test_module_hygiene_and_domain_prefixes() -> None:
    src_path = _REPO_ROOT / "src" / "smart_ads" / "contracts" / "stabilization.py"
    expect_pure_contract_module(src_path)
    expect_line_budgets(src_path)
    expect_line_budgets(Path(__file__), Path(__file__).with_name("_s16_instances.py"))
    expect_no_asserts(src_path, Path(__file__), Path(__file__).with_name("_s16_instances.py"))
    _expect(ADR_P1_DOMAIN_PREFIXES[STABILIZATION_HOUR_BUCKET_SCHEMA] == "SMART-ADS:STABILIZATION-HOUR:V1\n", "hour prefix")
    _expect(
        ADR_P1_DOMAIN_PREFIXES[STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA] == "SMART-ADS:STABILIZATION-COMPLETION:V1\n",
        "completion prefix",
    )


def test_relative_hour_arithmetic_and_integer_slo_boundary() -> None:
    s0, e0 = compute_stabilization_bucket_window(_CUTOVER_TS, 0)
    s1, e1 = compute_stabilization_bucket_window(_CUTOVER_TS, 1)
    s335, e335 = compute_stabilization_bucket_window(_CUTOVER_TS, 335)
    _expect(s0 == _CUTOVER_TS and e0 == s1 and s335 != e335, "contiguous relative microsecond intervals")
    _expect(s0.endswith(".123456Z") and e335 == compute_stabilization_coverage_end_utc(_CUTOVER_TS), "no civil rounding")
    _expect(e335 == "2026-12-15T10:15:30.123456Z", "exact +336h timestamp")
    _expect(not is_error_rate_below_slo(0, 0), "0 queries fails")
    _expect(not is_error_rate_below_slo(1, 100_000), "exact 0.001% (1/100000) fails strictly < 0.001%")
    _expect(is_error_rate_below_slo(1, 100_001), "1/100001 strictly below 0.001% passes")


def test_stabilization_bucket_p1_roundtrip_and_negatives() -> None:
    signed_ok = _sign(_bucket_core(7, err=1, gw=100_001))
    parsed = StabilizationHourBucket.from_dict(signed_ok, require_signed=True)
    _expect(parsed.slo_met is True and parsed.bucket_index == 7, "roundtrip PASS")
    disq = StabilizationHourBucket.from_dict(_sign(_bucket_core(7, healthy=False)), require_signed=True)
    _expect(disq.slo_met is False, "disqualifying unhealthy bucket representable")
    lying = _bucket_core(7, err=1, gw=100_000)
    lying["slo_met"] = True
    with pytest.raises(ClosedValidationError, match="slo_met"):
        StabilizationHourBucket.from_dict({**lying, "integrity": _integrity(signed=False)})
    for mut in (
        lambda c: c.update({"bucket_start_at_utc": "2026-12-01T10:00:00.000000Z"}),
        lambda c: c.update({"slo_max_error_rate_ppm": 11}),
        lambda c: c["flag_routing_evidence"].reverse(),
        lambda c: c["flag_routing_evidence"][1].update({"source_ref": c["flag_routing_evidence"][0]["source_ref"]}),
        lambda c: c["flag_routing_evidence"][1].update({"observed_at_utc": c["bucket_end_at_utc"]}),
        lambda c: c["monitor_heartbeat"].update({"heartbeat_at_utc": c["bucket_end_at_utc"]}),
        lambda c: c.update({"evaluated_at_utc": _CUTOVER_TS}),
    ):
        bad = _bucket_core(1)
        mut(bad)
        with pytest.raises(ClosedValidationError):
            StabilizationHourBucket.from_dict({**bad, "integrity": _integrity(signed=False)})


def test_stabilization_completion_roundtrip_and_negatives() -> None:
    signed = _sign(_completion_core())
    comp = StabilizationPeriodCompletionRecord.from_dict(signed, require_signed=True)
    _expect(len(comp.bucket_locators) == 336 and comp.gap_count == 0, "completion 336")
    for fn in (
        lambda c: c["bucket_locators"].pop(),
        lambda c: c["bucket_locators"].append(_loc(STABILIZATION_HOUR_BUCKET_SCHEMA, tag="extra")),
        lambda c: c["bucket_locators"].__setitem__(10, c["bucket_locators"][0]),
        lambda c: c.update({"gap_count": 1}),
        lambda c: c.update({"bucket_count": 335}),
        lambda c: c.update({"coverage_end_at_utc": "2026-12-15T10:15:30.123457Z"}),
        lambda c: c.update({"routing_target": "/legacy"}),
    ):
        bad = _completion_core()
        fn(bad)
        with pytest.raises(ClosedValidationError):
            StabilizationPeriodCompletionRecord.from_dict({**bad, "integrity": _integrity(signed=False)})
    _expect(FlagRoutingObservation.from_dict(_bucket_core()["flag_routing_evidence"][0]).source_ref == "source:conductor-runtime", "obs")
    _expect(MonitorHeartbeat.from_dict(_bucket_core()["monitor_heartbeat"]).healthy is True, "hb")
