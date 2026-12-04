"""Contract tests for incident_rollback_target, incident_rollback_result/v1 and incident_rollback_receipt/v1 (S16 Wave 1B)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import (
    ADR_P1_DOMAIN_PREFIXES,
    ClosedValidationError,
    INCIDENT_ROLLBACK_RECEIPT_SCHEMA,
    INCIDENT_ROLLBACK_RESULT_SCHEMA,
    INCIDENT_ROLLBACK_TARGET_KEYS,
    IncidentRollbackReceipt,
    IncidentRollbackResult,
    IncidentRollbackTarget,
    validate_incident_rollback_target_subject,
)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.jcs import jcs_sha256
from tests.contract._s14_instances import _integrity, _loc, _sign
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts, expect_pure_contract_module

_REPO_ROOT = Path(__file__).resolve().parents[2]
_HEX40_A = "a" * 40
_CUTOVER_TS = "2026-12-01T10:15:30.123456Z"
_TRANSITION_TS = "2026-12-01T12:00:00.250000Z"
_DONE_TS = "2026-12-01T12:00:01.000000Z"
_SHA_A = "sha256:" + "a" * 64
_SHA_B = "sha256:" + "b" * 64


def _disq_locs() -> list[dict[str, Any]]:
    items = [_loc("smart_ads/stabilization_hour_bucket/v1", tag="bad-b")]
    items.sort(key=lambda d: d["content_digest"])
    return items


def _subject_core() -> dict[str, Any]:
    cut_loc = _loc("smart_ads/cutover_execution_result/v1", tag="cut")
    rb_loc = _loc("smart_ads/consumer_deployment_readback/v1", tag="rb")
    return {
        "subject_kind": "incident_rollback_target",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "cutover_effect_proof_locator": _loc("smart_ads/effect_proof/v1", tag="cep"),
        "cutover_execution_result_locator": cut_loc,
        "cutover_execution_result_digest": cut_loc["content_digest"],
        "tripartite_cutover_digest": _SHA_A,
        "effective_cutover_at_utc": _CUTOVER_TS,
        "disqualifying_evidence_locators": _disq_locs(),
        "rollback_prestate_locator": _loc("smart_ads/rollback_prestate_record/v1", tag="pre"),
        "consumer_repository": CONSUMER_REPOSITORY,
        "consumer_commit_sha": _HEX40_A,
        "consumer_deployment_readback_locator": rb_loc,
        "consumer_deployment_readback_digest": rb_loc["content_digest"],
        "consumer_feature_flag_contract_locator": _loc("smart_ads/consumer_feature_flag_contract/v1", tag="ff"),
        "ibvi_ads_delegation_contract_locator": _loc("smart_ads/ibvi_ads_delegation_contract/v1", tag="dg"),
        "flag_key": "smart_ads_live_read_enabled",
        "routing_target": "/ibvi-ads",
        "write_plane_and_ibvi_ads_preserved": True,
    }


def _result_core() -> dict[str, Any]:
    s = _subject_core()
    s.pop("subject_kind")
    return {
        "$schema": INCIDENT_ROLLBACK_RESULT_SCHEMA,
        "incident_rollback_result_id": "inc-rb-res-01",
        **s,
        "toggle_event_locator": _loc("smart_ads/rollback_toggle_event/v1", tag="tog"),
        "feature_flag_ack_locator": _loc("smart_ads/feature_flag_ack_record/v1", tag="ack"),
        "rollback_drain_locator": _loc("smart_ads/rollback_drain_record/v1", tag="drn"),
        "feature_flag_readback_locator": _loc("smart_ads/feature_flag_readback_record/v1", tag="fbr"),
        "final_flag_enabled": False,
        "effective_legacy_path_transition_at_utc": _TRANSITION_TS,
        "completed_at_utc": _DONE_TS,
        "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-r"),
    }


def _receipt_core() -> dict[str, Any]:
    res = _result_core()
    final_rb = _loc("smart_ads/consumer_deployment_readback/v1", tag="final-rb")
    return {
        "$schema": INCIDENT_ROLLBACK_RECEIPT_SCHEMA,
        "incident_rollback_receipt_id": "inc-rb-rcpt-01",
        "migration_run_context_locator": res["migration_run_context_locator"],
        "cutover_effect_proof_locator": res["cutover_effect_proof_locator"],
        "cutover_execution_result_locator": res["cutover_execution_result_locator"],
        "cutover_execution_result_digest": res["cutover_execution_result_digest"],
        "tripartite_cutover_digest": res["tripartite_cutover_digest"],
        "effective_cutover_at_utc": res["effective_cutover_at_utc"],
        "disqualifying_evidence_locators": res["disqualifying_evidence_locators"],
        "rollback_prestate_locator": res["rollback_prestate_locator"],
        "rollback_toggle_event_locator": res["toggle_event_locator"],
        "feature_flag_ack_locator": res["feature_flag_ack_locator"],
        "rollback_drain_locator": res["rollback_drain_locator"],
        "feature_flag_readback_locator": res["feature_flag_readback_locator"],
        "rollback_query_log_locator": _loc("smart_ads/rollback_query_log/v1", tag="qlog"),
        "incident_rollback_result_locator": _loc(INCIDENT_ROLLBACK_RESULT_SCHEMA, tag="res"),
        "incident_rollback_effect_proof_locator": _loc("smart_ads/effect_proof/v1", tag="irep"),
        "final_legacy_readback_locator": final_rb,
        "final_legacy_readback_digest": final_rb["content_digest"],
        "gateway_id_set_digest": jcs_sha256(["q-1"]),
        "transition_probe_id_set_digest": jcs_sha256(["q-b"]),
        "legacy_id_set_digest": jcs_sha256(["q-2"]),
        "injected_id_set_digest": jcs_sha256(["q-1", "q-2", "q-b"]),
        "completed_id_set_digest": jcs_sha256(["q-1", "q-2", "q-b"]),
        "gateway_success_count": 200,
        "legacy_success_count": 400,
        "transition_probe_count": 1,
        "transition_duration_ms": 250,
        "final_flag_enabled": False,
        "write_plane_and_ibvi_ads_preserved": True,
        "missing_count": 0,
        "duplicate_count": 0,
        "disallowed_route_count": 0,
        "error_count": 0,
        "effective_legacy_path_transition_at_utc": _TRANSITION_TS,
        "completed_at_utc": _DONE_TS,
        "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-rcpt"),
    }


def test_module_hygiene_and_domain_prefixes() -> None:
    src_path = _REPO_ROOT / "src" / "smart_ads" / "contracts" / "incident_rollback.py"
    expect_pure_contract_module(src_path)
    expect_line_budgets(src_path, Path(__file__))
    expect_no_asserts(src_path, Path(__file__))
    _expect(len(INCIDENT_ROLLBACK_TARGET_KEYS) == 18, "18 closed target keys")
    _expect(ADR_P1_DOMAIN_PREFIXES[INCIDENT_ROLLBACK_RESULT_SCHEMA] == "SMART-ADS:INCIDENT-ROLLBACK-RESULT:V1\n", "res pfx")
    _expect(ADR_P1_DOMAIN_PREFIXES[INCIDENT_ROLLBACK_RECEIPT_SCHEMA] == "SMART-ADS:INCIDENT-ROLLBACK-RECEIPT:V1\n", "rcpt pfx")


def test_subject_result_and_receipt_roundtrip_and_negatives() -> None:
    subj = IncidentRollbackTarget.from_dict(_subject_core())
    preparsed = IncidentRollbackTarget.from_dict({
        **_subject_core(),
        "disqualifying_evidence_locators": list(subj.disqualifying_evidence_locators),
    })
    _expect(preparsed == subj, "pre-parsed ArtifactLocator list accepted")
    res = IncidentRollbackResult.from_dict(_sign(_result_core()), require_signed=True)
    rcpt = IncidentRollbackReceipt.from_dict(_sign(_receipt_core()), require_signed=True)
    _expect(validate_incident_rollback_target_subject(subj, res).flag_key == res.flag_key, "subject matches result")
    _expect(rcpt.transition_duration_ms == 250, "receipt ok")

    bad_subj = _subject_core()
    bad_subj["flag_key"] = "other_flag"
    with pytest.raises(ClosedValidationError, match="flag_key"):
        validate_incident_rollback_target_subject(bad_subj, res)

    for mut in (
        lambda c: c.update({"disqualifying_evidence_locators": [_loc("smart_ads/rollback_test_receipt/v1", tag="x")]}),
        lambda c: c.update({"write_plane_and_ibvi_ads_preserved": False}),
        lambda c: c.update({"final_flag_enabled": True}),
        lambda c: c.update({"effective_legacy_path_transition_at_utc": _CUTOVER_TS}),
        lambda c: c.update({"completed_at_utc": "2026-12-01T12:00:00.200000Z"}),
    ):
        bad = _result_core()
        mut(bad)
        with pytest.raises(ClosedValidationError):
            IncidentRollbackResult.from_dict({**bad, "integrity": _integrity(signed=False)})

    for mut in (
        lambda c: c.update({"transition_duration_ms": 501}),
        lambda c: c.update({"missing_count": 1}),
        lambda c: c.update({"gateway_success_count": 0}),
        lambda c: c.update({"write_plane_and_ibvi_ads_preserved": False}),
    ):
        bad = _receipt_core()
        mut(bad)
        with pytest.raises(ClosedValidationError):
            IncidentRollbackReceipt.from_dict({**bad, "integrity": _integrity(signed=False)})
