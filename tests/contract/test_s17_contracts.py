"""Closed contract tests for Subproject 17 legacy-retirement & migration-completion envelopes."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from smart_ads.contracts import (
    ADR_DATA_DOMAIN_PREFIXES,
    ADR_P1_DOMAIN_PREFIXES,
    ArtifactLocator,
    ClassifiedOperation,
    ClosedValidationError,
    EffectiveOperation,
    LEGACY_DEPLOYMENT_READBACK_SCHEMA,
    LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA,
    LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA,
    LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA,
    LegacyDeploymentReadback,
    LegacyDeploymentStateSnapshot,
    LegacyReadEndpointInventory,
    LegacySurfaceEnumerationContract,
    MIGRATION_COMPLETION_RECORD_SCHEMA,
    MigrationCompletionRecord,
    PERMITTED_SOURCE_ARTIFACT_TYPES,
    PRESERVED_WRITE_CLASSES,
    RETIREMENT_BUCKET_COUNT,
    RETIREMENT_EXECUTION_RESULT_SCHEMA,
    RETIREMENT_HOUR_BUCKET_SCHEMA,
    RETIREMENT_TARGET_KEYS,
    RETIREMENT_VERIFICATION_RECORD_SCHEMA,
    RetiredReadCallObservation,
    RetirementExecutionResult,
    RetirementHourBucket,
    RetirementTarget,
    RetirementVerificationRecord,
    canonicalize_jcs,
    compute_deployment_source_set_digest,
    compute_legacy_read_write_disjointness_digest,
    compute_legacy_static_source_set_digest,
    compute_preserved_write_id_set_digest,
    compute_retired_read_id_set_digest,
    compute_retirement_bucket_window,
    compute_retirement_coverage_end_utc,
    operation_identity_dict,
    require_classification_matches_readback,
    validate_retirement_target_subject,
)
from tests.contract._s14_instances import _integrity, _loc, _sign
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts

_HEX40_A, _HEX40_B = "a" * 40, "b" * 40
_SHA_A, _SHA_B, _SHA_C, _SHA_D = (f"sha256:{ch * 64}" for ch in "abcd")
_T_ISSUED, _T_VALID = "2026-12-15T10:00:00.000000Z", "2026-12-16T10:00:00.000000Z"
_T_EFF, _T_DONE = "2026-12-15T11:15:30.123456Z", "2026-12-15T11:15:31.000000Z"
_RETIRED_IDS = ("op:read-campaign-stats", "op:read-legacy-adset")


def _sorted_locs(locs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(locs, key=lambda d: canonicalize_jcs(d))


def _all_six_sources() -> list[dict[str, Any]]:
    return _sorted_locs([_loc(schema, tag=f"src-{i}") for i, schema in enumerate(PERMITTED_SOURCE_ARTIFACT_TYPES)])


def _op_specs() -> list[tuple[str, str, str | None, str]]:
    rows = [(_RETIRED_IDS[0], "retire_read", None, "active"), (_RETIRED_IDS[1], "retire_read", None, "inactive")]
    rows.extend((f"op:write-{idx:02d}-{c}", "preserve_write", c, "active") for idx, c in enumerate(PRESERVED_WRITE_CLASSES))
    return sorted(rows, key=lambda r: r[0].encode("utf-8"))


def _effective_ops(sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "operation_id": op_id, "kind": "http_endpoint", "protocol": "https",
            "method": "GET" if plane == "retire_read" else "POST",
            "normalized_path_or_selector": f"/v1/{op_id}", "resolved_source_refs": [sources[0]],
            "effective_deployment_state": state,
        }
        for op_id, plane, _cls, state in _op_specs()
    ]


def _classified_ops(sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "operation_id": op_id, "kind": "http_endpoint", "protocol": "https",
            "method": "GET" if plane == "retire_read" else "POST",
            "normalized_path_or_selector": f"/v1/{op_id}", "resolved_source_refs": [sources[0]],
            "plane": plane, "preserved_class": cls_name,
            "inactive_evidence_locator": sources[1] if state == "inactive" else None,
        }
        for op_id, plane, cls_name, state in _op_specs()
    ]


def _enum_core() -> dict[str, Any]:
    return {
        "$schema": LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA, "enumeration_contract_id": "enum-contract-01",
        "root_selectors": ["legacy-api", "legacy-worker"], "traversal_algorithm_id": "alg:bfs-source-v1",
        "traversal_algorithm_digest": _SHA_A, "normalization_algorithm_id": "alg:norm-url-v1",
        "normalization_algorithm_digest": _SHA_B, "operation_id_derivation_id": "alg:op-id-v1",
        "operation_id_derivation_digest": _SHA_C, "completeness_check_ids": ["chk:all-roots", "chk:disjoint"],
        "permitted_source_artifact_types": list(PERMITTED_SOURCE_ARTIFACT_TYPES),
        "issued_at_utc": _T_ISSUED, "valid_until_utc": _T_VALID,
    }


def _snapshot_core() -> dict[str, Any]:
    roots = _sorted_locs([_loc(t, tag=f"root-{i}") for i, t in enumerate(PERMITTED_SOURCE_ARTIFACT_TYPES) if t != LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA])
    return {
        "$schema": LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA, "snapshot_id": "snap-01",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "environment_ref": "env:prod", "cell_ref": "cell:cell-01", "captured_at_utc": _T_ISSUED,
        "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-snap"),
        "deployed_release_identity": {"repository": "mbras-tech/mbras-campaigns", "commit_sha": _HEX40_A, "tree_oid": _HEX40_B},
        "runtime_binary_digest": _SHA_A, "effective_configuration_digest": _SHA_B,
        "routing_digest": _SHA_C, "service_graph_digest": _SHA_D,
        "configured_source_root_locators": roots, "linearization_id": "lin-snap-01",
    }


def _readback_core(tag: str = "rb") -> dict[str, Any]:
    sources = _all_six_sources()
    src_locs = [ArtifactLocator.from_dict(s) for s in sources]
    seam_loc = _loc("smart_ads/legacy_seam_release/v1", tag="seam")
    return {
        "$schema": LEGACY_DEPLOYMENT_READBACK_SCHEMA,
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "legacy_seam_release_locator": seam_loc, "legacy_seam_release_digest": seam_loc["content_digest"],
        "captured_at_utc": _T_ISSUED, "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag=f"clk-{tag}"),
        "environment_ref": "env:prod", "cell_ref": "cell:cell-01",
        "deployed_release_identity": {"repository": "mbras-tech/mbras-campaigns", "commit_sha": _HEX40_A, "tree_oid": _HEX40_B},
        "runtime_binary_digest": _SHA_A,
        "legacy_deployment_state_snapshot_locator": _loc(LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA, tag="snap"),
        "legacy_surface_enumeration_contract_locator": _loc(LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA, tag="enum"),
        "capture_tool_git_artifact_provenance_locator": _loc("smart_ads/git_artifact_provenance/v1", tag="tool-git"),
        "capture_tool_wheel_build_provenance_locator": _loc("smart_ads/wheel_build_provenance/v1", tag="tool-whl"),
        "capture_method_version": "capture-v1", "capture_algorithm_digest": _SHA_B,
        "deployment_source_locators": sources, "deployment_source_set_digest": compute_deployment_source_set_digest(src_locs),
        "effective_operations": _effective_ops(sources),
    }


def _inventory_core() -> dict[str, Any]:
    sources = _all_six_sources()
    rb_loc = _loc(LEGACY_DEPLOYMENT_READBACK_SCHEMA, tag="rb-inv")
    seam_loc = _loc("smart_ads/legacy_seam_release/v1", tag="seam")
    git_locs = _sorted_locs([_loc("smart_ads/git_artifact_provenance/v1", tag="g1"), _loc("smart_ads/git_artifact_provenance/v1", tag="g2")])
    classified = _classified_ops(sources)
    a_ids = [o["operation_id"] for o in classified if o["plane"] == "retire_read"]
    b_ids = [o["operation_id"] for o in classified if o["plane"] == "preserve_write"]
    return {
        "$schema": LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA, "inventory_id": "inv-01",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "legacy_deployment_readback_locator": rb_loc, "legacy_deployment_readback_digest": rb_loc["content_digest"],
        "legacy_seam_release_locator": seam_loc, "legacy_seam_release_digest": seam_loc["content_digest"],
        "release_commit_sha": _HEX40_A, "static_git_source_locators": git_locs,
        "static_git_source_set_digest": compute_legacy_static_source_set_digest([ArtifactLocator.from_dict(g) for g in git_locs]),
        "classified_operations": classified,
        "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(a_ids),
        "preserved_write_operation_ids_digest": compute_preserved_write_id_set_digest(b_ids),
        "inventory_disjointness_digest": compute_legacy_read_write_disjointness_digest(a_ids, b_ids),
        "finalized_at_utc": _T_ISSUED, "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-inv"),
    }


def _target_core() -> dict[str, Any]:
    inv_loc = _loc(LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA, tag="inv")
    pre_loc = _loc(LEGACY_DEPLOYMENT_READBACK_SCHEMA, tag="auth-boundary-rb")  # pre-authorization readback
    return {
        "subject_kind": "retirement_target",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "stabilization_period_completion_record_locator": _loc("smart_ads/stabilization_period_completion_record/v1", tag="stab-comp"),
        "legacy_read_endpoint_inventory_locator": inv_loc, "legacy_read_endpoint_inventory_digest": inv_loc["content_digest"],
        "pre_effect_legacy_deployment_readback_locator": pre_loc,
        "pre_effect_legacy_deployment_readback_digest": pre_loc["content_digest"],
        "decommission_configuration_digest": _SHA_A, "tenant_ref": "tenant:ibvi",
        "binding_ref": "binding:ads-prod", "target_resource_ref": "resource:legacy-read-plane",
    }


def _ret_result_core() -> dict[str, Any]:
    tgt = _target_core()
    res_rb = _loc(LEGACY_DEPLOYMENT_READBACK_SCHEMA, tag="resv-rb")
    pre_rb = _loc(LEGACY_DEPLOYMENT_READBACK_SCHEMA, tag="pre-effect-rb")  # distinct from the target readback
    return {
        "$schema": RETIREMENT_EXECUTION_RESULT_SCHEMA, "retirement_result_id": "ret-res-01",
        "migration_run_context_locator": tgt["migration_run_context_locator"],
        "legacy_read_endpoint_inventory_locator": tgt["legacy_read_endpoint_inventory_locator"],
        "legacy_read_endpoint_inventory_digest": tgt["legacy_read_endpoint_inventory_digest"],
        "decommission_configuration_digest": tgt["decommission_configuration_digest"],
        "tenant_ref": tgt["tenant_ref"], "binding_ref": tgt["binding_ref"],
        "target_resource_ref": tgt["target_resource_ref"],
        "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(_RETIRED_IDS),
        "actual_changed_operation_ids": list(_RETIRED_IDS), "changed_preserved_operation_ids": [],
        "reservation_boundary_readback_locator": res_rb, "reservation_boundary_readback_digest": res_rb["content_digest"],
        "pre_effect_boundary_readback_locator": pre_rb, "pre_effect_boundary_readback_digest": pre_rb["content_digest"],
        "effective_retirement_at_utc": _T_EFF, "completed_at_utc": _T_DONE,
        "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-res"),
        "write_plane_and_ibvi_ads_preserved": True,
    }


def _ret_bucket_core(idx: int = 0, *, gw: int = 500, direct: int = 0, coverage: bool = True, healthy: bool = True) -> dict[str, Any]:
    start, end = compute_retirement_bucket_window(_T_EFF, idx)
    mid = start.replace(".123456Z", ".623456Z")
    clk = _loc("smart_ads/clock_attestation/v1", tag=f"clk-b-{idx}")
    res_loc, inv_loc = _loc(RETIREMENT_EXECUTION_RESULT_SCHEMA, tag="ret-res"), _loc(LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA, tag="inv")
    obs = [{"operation_id": op_id, "direct_call_count": direct if i == 0 else 0} for i, op_id in enumerate(_RETIRED_IDS)]
    hbs = [
        {"monitor_ref": "monitor:alpha", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": start, "clock_attestation_locator": clk},
        {"monitor_ref": "monitor:beta", "healthy": healthy, "status_code": "healthy" if healthy else "unhealthy", "heartbeat_at_utc": mid, "clock_attestation_locator": clk},
    ]
    return {
        "$schema": RETIREMENT_HOUR_BUCKET_SCHEMA, "bucket_id": f"ret-b-{idx:03d}",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "retirement_execution_result_locator": res_loc, "retirement_execution_result_digest": res_loc["content_digest"],
        "legacy_read_endpoint_inventory_locator": inv_loc, "legacy_read_endpoint_inventory_digest": inv_loc["content_digest"],
        "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(_RETIRED_IDS),
        "effective_retirement_at_utc": _T_EFF, "bucket_index": idx, "bucket_start_at_utc": start,
        "bucket_end_at_utc": end, "gateway_query_count": gw, "direct_legacy_read_call_count": direct,
        "retired_read_call_observations": obs, "routing_coverage_complete": coverage,
        "telemetry_source_ref": "telemetry:ret-gw", "monitor_heartbeats": hbs,
        "retirement_slo_met": bool(gw > 0 and direct == 0 and coverage and healthy),
        "evaluated_at_utc": end, "clock_attestation_locator": clk,
    }


def _ret_ver_core() -> dict[str, Any]:
    res_loc, inv_loc = _loc(RETIREMENT_EXECUTION_RESULT_SCHEMA, tag="ret-res"), _loc(LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA, tag="inv")
    end = compute_retirement_coverage_end_utc(_T_EFF)
    return {
        "$schema": RETIREMENT_VERIFICATION_RECORD_SCHEMA, "verification_id": "ret-ver-01",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "retirement_effect_proof_locator": _loc("smart_ads/effect_proof/v1", tag="ret-ep"),
        "retirement_execution_result_locator": res_loc, "retirement_execution_result_digest": res_loc["content_digest"],
        "legacy_read_endpoint_inventory_locator": inv_loc, "legacy_read_endpoint_inventory_digest": inv_loc["content_digest"],
        "effective_retirement_at_utc": _T_EFF, "coverage_start_at_utc": _T_EFF, "coverage_end_at_utc": end,
        "bucket_locators": [_loc(RETIREMENT_HOUR_BUCKET_SCHEMA, tag=f"rb-{i:03d}") for i in range(RETIREMENT_BUCKET_COUNT)],
        "bucket_count": RETIREMENT_BUCKET_COUNT, "gap_count": 0, "completed_at_utc": end,
        "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-ver"),
    }


def _completion_core() -> dict[str, Any]:
    pairs = {
        "legacy_seam_release": _loc("smart_ads/legacy_seam_release/v1", tag="seam"),
        "readiness_attestation": _loc("smart_ads/readiness_attestation/v1", tag="att"),
        "cutover_execution_result": _loc("smart_ads/cutover_execution_result/v1", tag="cut"),
        "stabilization_period_completion_record": _loc("smart_ads/stabilization_period_completion_record/v1", tag="stab"),
        "stabilization_retention_root_set_head": _loc("smart_ads/retention_root_set_head/v1", tag="head"),
        "retirement_execution_result": _loc(RETIREMENT_EXECUTION_RESULT_SCHEMA, tag="ret-res"),
        "legacy_read_endpoint_inventory": _loc(LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA, tag="inv"),
        "retirement_verification_record": _loc(RETIREMENT_VERIFICATION_RECORD_SCHEMA, tag="ret-ver"),
    }
    core: dict[str, Any] = {
        "$schema": MIGRATION_COMPLETION_RECORD_SCHEMA, "completion_id": "mig-comp-01",
        "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="run"),
        "readiness_manifest_locator": _loc("smart_ads/migration_manifest/v1", tag="man"), "readiness_manifest_digest": _SHA_A,
        "manifest_validation_record_locator": _loc("smart_ads/manifest_validation_record/v1", tag="mvr"),
        "readiness_attestation_effect_proof_locator": _loc("smart_ads/effect_proof/v1", tag="att-ep"),
        "cutover_authorization_locator": _loc("smart_ads/authorization_receipt/v1", tag="cut-a"),
        "cutover_reservation_locator": _loc("smart_ads/authorization_reservation_record/v1", tag="cut-r"),
        "cutover_execution_locator": _loc("smart_ads/execution_receipt/v1", tag="cut-e"),
        "cutover_consumption_locator": _loc("smart_ads/authorization_consumption_record/v1", tag="cut-c"),
        "cutover_effect_proof_locator": _loc("smart_ads/effect_proof/v1", tag="cut-ep"),
        "retirement_authorization_locator": _loc("smart_ads/authorization_receipt/v1", tag="ret-a"),
        "retirement_reservation_locator": _loc("smart_ads/authorization_reservation_record/v1", tag="ret-r"),
        "retirement_execution_locator": _loc("smart_ads/execution_receipt/v1", tag="ret-e"),
        "retirement_consumption_locator": _loc("smart_ads/authorization_consumption_record/v1", tag="ret-c"),
        "retirement_effect_proof_locator": _loc("smart_ads/effect_proof/v1", tag="ret-ep"),
        "completed_at_utc": compute_retirement_coverage_end_utc(_T_EFF),
        "clock_attestation_locator": _loc("smart_ads/clock_attestation/v1", tag="clk-comp"),
    }
    for prefix, loc in pairs.items():
        core[f"{prefix}_locator"], core[f"{prefix}_digest"] = loc, loc["content_digest"]
    return core


def _check_envelope_basics(cls: type[Any], core: dict[str, Any]) -> None:
    unsigned, signed = {**core, "integrity": _integrity(signed=False)}, _sign(core)
    _expect(cls.from_dict(unsigned, require_signed=False).to_dict() == unsigned, f"{cls.__name__} unsigned")
    _expect(cls.from_dict(signed, require_signed=True).to_dict() == signed, f"{cls.__name__} signed")
    bad_sig = {**signed, "integrity": {**signed["integrity"], "content_digest": _SHA_D}}
    victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
    for bad, req in (({**unsigned, "extra": 1}, False), ({k: v for k, v in unsigned.items() if k != victim}, False), ({**unsigned, "$schema": "smart_ads/wrong/v1"}, False), (unsigned, True), (bad_sig, True)):
        with pytest.raises(ClosedValidationError):
            cls.from_dict(bad, require_signed=req)


def test_module_hygiene_prefixes_and_digest_helpers() -> None:
    expect_line_budgets(Path(__file__))
    expect_no_asserts(Path(__file__))
    _expect(len(ADR_DATA_DOMAIN_PREFIXES) == 14, f"expected 14 data prefixes, got {len(ADR_DATA_DOMAIN_PREFIXES)}")
    for k, v in (("deployment_source_set", "SMART-ADS:DEPLOYMENT-SOURCE-SET:V1\n"), ("legacy_static_source_set", "SMART-ADS:LEGACY-STATIC-SOURCE-SET:V1\n"), ("retired_read_id_set", "SMART-ADS:RETIRED-READ-ID-SET:V1\n"), ("preserved_write_id_set", "SMART-ADS:PRESERVED-WRITE-ID-SET:V1\n"), ("legacy_read_write_disjointness", "SMART-ADS:LEGACY-READ-WRITE-DISJOINTNESS:V1\n")):
        _expect(ADR_DATA_DOMAIN_PREFIXES[k] == v, f"data prefix {k}")
    for cls, pfx in ((LegacyDeploymentStateSnapshot, "SMART-ADS:LEGACY-DEPLOYMENT-STATE:V1\n"), (LegacySurfaceEnumerationContract, "SMART-ADS:LEGACY-SURFACE-ENUMERATION:V1\n"), (LegacyDeploymentReadback, "SMART-ADS:LEGACY-DEPLOYMENT-READBACK:V1\n"), (LegacyReadEndpointInventory, "SMART-ADS:LEGACY-READ-ENDPOINT-INVENTORY:V1\n"), (RetirementExecutionResult, "SMART-ADS:RETIREMENT-RESULT:V1\n"), (RetirementHourBucket, "SMART-ADS:RETIREMENT-HOUR:V1\n"), (RetirementVerificationRecord, "SMART-ADS:RETIREMENT-VERIFICATION:V1\n"), (MigrationCompletionRecord, "SMART-ADS:MIGRATION-COMPLETION:V1\n")):
        _expect(ADR_P1_DOMAIN_PREFIXES[cls.SCHEMA] == pfx, f"P1 prefix {cls.SCHEMA}")
    srcs = [ArtifactLocator.from_dict(s) for s in _all_six_sources()]
    _expect(compute_deployment_source_set_digest(srcs) == compute_deployment_source_set_digest(reversed(srcs)), "source order")
    with pytest.raises(ClosedValidationError):
        compute_deployment_source_set_digest([ArtifactLocator.from_digest("smart_ads/clock_attestation/v1", _SHA_A)])
    g1, g2 = ArtifactLocator.from_digest("smart_ads/git_artifact_provenance/v1", _SHA_A), ArtifactLocator.from_digest("smart_ads/git_artifact_provenance/v1", _SHA_B)
    _expect(compute_legacy_static_source_set_digest([g1, g2]) == compute_legacy_static_source_set_digest([g2, g1]), "static order")
    _expect(compute_retired_read_id_set_digest(["b", "a"]) == compute_retired_read_id_set_digest(["a", "b"]), "retired order")
    _expect(compute_preserved_write_id_set_digest(["w2", "w1"]) == compute_preserved_write_id_set_digest(["w1", "w2"]), "preserved order")
    _expect(compute_legacy_read_write_disjointness_digest(["a"], ["b"]) == compute_legacy_read_write_disjointness_digest(["a"], ["b"]), "disjoint ok")
    with pytest.raises(ClosedValidationError, match="overlap"):
        compute_legacy_read_write_disjointness_digest(["op:1"], ["op:1"])


def test_enumeration_and_snapshot_contracts() -> None:
    _check_envelope_basics(LegacySurfaceEnumerationContract, _enum_core())
    _check_envelope_basics(LegacyDeploymentStateSnapshot, _snapshot_core())
    for mut in (lambda c: c.update({"valid_until_utc": _T_ISSUED}), lambda c: c.update({"valid_until_utc": "2026-12-15T09:59:59.000000Z"}), lambda c: c.update({"issued_at_utc": "2026-12-15T10:00:00Z"}), lambda c: c.update({"permitted_source_artifact_types": list(PERMITTED_SOURCE_ARTIFACT_TYPES[:-1])}), lambda c: c.update({"root_selectors": ["z", "a"]})):
        bad = _enum_core(); mut(bad)
        with pytest.raises(ClosedValidationError):
            LegacySurfaceEnumerationContract.from_dict({**bad, "integrity": _integrity(signed=False)})
    self_loc = _loc(LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA, tag="self")
    for mut in (lambda c: c.update({"configured_source_root_locators": _sorted_locs([*c["configured_source_root_locators"], self_loc])}), lambda c: c.update({"captured_at_utc": "2026-12-15T10:00:00Z"}), lambda c: c["deployed_release_identity"].update({"repository": "wrong/repo"}), lambda c: c.update({"routing_digest": "bad"})):
        bad = _snapshot_core(); mut(bad)
        with pytest.raises(ClosedValidationError):
            LegacyDeploymentStateSnapshot.from_dict({**bad, "integrity": _integrity(signed=False)})


def test_readback_and_inventory_contracts() -> None:
    _expect(len(LegacyDeploymentReadback.CORE_KEYS - {"$schema"}) == 18, "readback has 18 non-$schema keys (19 CORE_KEYS)")
    _check_envelope_basics(LegacyDeploymentReadback, _readback_core())
    _check_envelope_basics(LegacyReadEndpointInventory, _inventory_core())
    rb_core = _readback_core()
    part, extra_src = rb_core["deployment_source_locators"][:-1], _loc("smart_ads/git_artifact_provenance/v1", tag="unlisted")
    for mut in (lambda c: c.update({"deployment_source_locators": part, "deployment_source_set_digest": compute_deployment_source_set_digest([ArtifactLocator.from_dict(x) for x in part])}), lambda c: c.update({"deployment_source_set_digest": _SHA_D}), lambda c: c["effective_operations"].reverse(), lambda c: c["effective_operations"][0].update({"resolved_source_refs": [extra_src]}), lambda c: c["effective_operations"][0].update({"effective_deployment_state": "retired"}), lambda c: c.update({"legacy_seam_release_digest": _SHA_D})):
        bad = _readback_core(); mut(bad)
        with pytest.raises(ClosedValidationError):
            LegacyDeploymentReadback.from_dict({**bad, "integrity": _integrity(signed=False)})
    inv_ok, rb_ok = LegacyReadEndpointInventory.from_dict(_sign(_inventory_core()), require_signed=True), LegacyDeploymentReadback.from_dict(_sign(_readback_core()), require_signed=True)
    require_classification_matches_readback(inv_ok.classified_operations, rb_ok.effective_operations)
    _expect(set(operation_identity_dict(rb_ok.effective_operations[0])) == {"operation_id", "kind", "protocol", "method", "normalized_path_or_selector", "resolved_source_refs"}, "identity projection")
    _expect(type(EffectiveOperation.from_dict(_readback_core()["effective_operations"][0])) is EffectiveOperation and type(ClassifiedOperation.from_dict(_inventory_core()["classified_operations"][0])) is ClassifiedOperation, "op types")


def test_inventory_partition_digests_and_readback_matching_rejections() -> None:
    def _drop_class(c: dict[str, Any]) -> None:
        c["classified_operations"] = [o for o in c["classified_operations"] if o["preserved_class"] != PRESERVED_WRITE_CLASSES[-1]]
        c["preserved_write_operation_ids_digest"] = compute_preserved_write_id_set_digest([o["operation_id"] for o in c["classified_operations"] if o["plane"] == "preserve_write"])
    for mut in (_drop_class, lambda c: c.update({"static_git_source_set_digest": _SHA_D}), lambda c: c.update({"retired_read_operation_ids_digest": _SHA_D}), lambda c: c.update({"preserved_write_operation_ids_digest": _SHA_D}), lambda c: c.update({"inventory_disjointness_digest": _SHA_D}), lambda c: c["classified_operations"][0].update({"preserved_class": "ibvi_ads"}), lambda c: c["classified_operations"][2].update({"preserved_class": None})):
        bad = _inventory_core(); mut(bad)
        with pytest.raises(ClosedValidationError):
            LegacyReadEndpointInventory.from_dict({**bad, "integrity": _integrity(signed=False)})
    inv_ok = LegacyReadEndpointInventory.from_dict(_inventory_core() | {"integrity": _integrity(signed=False)})
    rb_ok = LegacyDeploymentReadback.from_dict(_readback_core() | {"integrity": _integrity(signed=False)})
    with pytest.raises(ClosedValidationError):
        require_classification_matches_readback(inv_ok.classified_operations[:-1], rb_ok.effective_operations)
    for idx, ev in ((1, None), (0, _all_six_sources()[1])):
        bad_ev = _inventory_core(); bad_ev["classified_operations"][idx]["inactive_evidence_locator"] = ev
        inv_bad = LegacyReadEndpointInventory.from_dict(bad_ev | {"integrity": _integrity(signed=False)})
        with pytest.raises(ClosedValidationError, match="inactive_evidence_locator"):
            require_classification_matches_readback(inv_bad.classified_operations, rb_ok.effective_operations)


def test_retirement_target_and_execution_result_contracts() -> None:
    _expect(len(RETIREMENT_TARGET_KEYS) == 11, f"expected 11 target keys, got {len(RETIREMENT_TARGET_KEYS)}")
    tgt_d = _target_core()
    tgt = RetirementTarget.from_dict(tgt_d)
    _expect(tgt.to_dict() == tgt_d, "target roundtrip")
    for bad in ({**tgt_d, "extra": 1}, {k: v for k, v in tgt_d.items() if k != "binding_ref"}, {**tgt_d, "subject_kind": "other"}, {**tgt_d, "tenant_ref": "bad"}, {**tgt_d, "legacy_read_endpoint_inventory_digest": _SHA_D}):
        with pytest.raises(ClosedValidationError):
            RetirementTarget.from_dict(bad)
    _check_envelope_basics(RetirementExecutionResult, _ret_result_core())
    res_signed = RetirementExecutionResult.from_dict(_sign(_ret_result_core()), require_signed=True)
    _expect(validate_retirement_target_subject(tgt, res_signed) == tgt, "target matches result")
    _expect(RetirementExecutionResult.from_dict(_sign({**_ret_result_core(), "completed_at_utc": _T_EFF}), require_signed=True).completed_at_utc == _T_EFF, "equal times ok")
    for mut in (lambda c: c.update({"changed_preserved_operation_ids": ["op:write-00-ibvi_ads"]}), lambda c: c.update({"write_plane_and_ibvi_ads_preserved": False}), lambda c: c.update({"write_plane_and_ibvi_ads_preserved": 1}), lambda c: c.update({"actual_changed_operation_ids": []}), lambda c: c.update({"completed_at_utc": _T_ISSUED})):
        bad = _ret_result_core(); mut(bad)
        with pytest.raises(ClosedValidationError):
            RetirementExecutionResult.from_dict({**bad, "integrity": _integrity(signed=False)})
    _expect(tgt.pre_effect_legacy_deployment_readback_locator != res_signed.pre_effect_boundary_readback_locator, "fixture readbacks distinct")
    other_pre = _loc(LEGACY_DEPLOYMENT_READBACK_SCHEMA, tag="other-pre")
    _expect(validate_retirement_target_subject({**tgt_d, "pre_effect_legacy_deployment_readback_locator": other_pre, "pre_effect_legacy_deployment_readback_digest": other_pre["content_digest"]}, res_signed).pre_effect_legacy_deployment_readback_locator.to_dict() == other_pre, "target pre-authorization readback is not bound to the pre-effect boundary readback")
    other_inv = _loc(LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA, tag="other-inv")
    for name, mutation in (("migration_run_context_locator", {"migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", tag="other-run")}), ("legacy_read_endpoint_inventory_locator", {"legacy_read_endpoint_inventory_locator": other_inv, "legacy_read_endpoint_inventory_digest": other_inv["content_digest"]}), ("decommission_configuration_digest", {"decommission_configuration_digest": _SHA_D}), ("tenant_ref", {"tenant_ref": "tenant:other"}), ("binding_ref", {"binding_ref": "binding:other"}), ("target_resource_ref", {"target_resource_ref": "resource:other"})):
        with pytest.raises(ClosedValidationError, match=name):
            validate_retirement_target_subject({**tgt_d, **mutation}, res_signed)


def test_retirement_hour_bucket_windows_idle_slo_and_strictness() -> None:
    s0, e0 = compute_retirement_bucket_window(_T_EFF, 0)
    s1, _ = compute_retirement_bucket_window(_T_EFF, 1)
    _, e167 = compute_retirement_bucket_window(_T_EFF, 167)
    _expect(s0 == _T_EFF and e0 == s1 and e167 == compute_retirement_coverage_end_utc(_T_EFF), "168 contiguous relative hours")
    for bad_idx in (-1, 168, True):
        with pytest.raises(ClosedValidationError):
            compute_retirement_bucket_window(_T_EFF, bad_idx)  # type: ignore[arg-type]
    _check_envelope_basics(RetirementHourBucket, _ret_bucket_core())
    idle = RetirementHourBucket.from_dict(_sign(_ret_bucket_core(gw=0)), require_signed=True)
    _expect(idle.gateway_query_count == 0 and idle.retirement_slo_met is False, "idle hour yields slo_met=False")
    _expect(RetiredReadCallObservation.from_dict({"operation_id": _RETIRED_IDS[0], "direct_call_count": 0}).direct_call_count == 0, "obs")
    for mut in (
        lambda c: c.update({"retirement_slo_met": True, "gateway_query_count": 0}),
        lambda c: c.update({"retirement_slo_met": True, "direct_legacy_read_call_count": 1, "retired_read_call_observations": [{"operation_id": _RETIRED_IDS[0], "direct_call_count": 1}, {"operation_id": _RETIRED_IDS[1], "direct_call_count": 0}]}),
        lambda c: c.update({"retirement_slo_met": True, "routing_coverage_complete": False}),
        lambda c: c.update({"retirement_slo_met": True, "monitor_heartbeats": [c["monitor_heartbeats"][0], {**c["monitor_heartbeats"][1], "healthy": False, "status_code": "unhealthy"}]}),
        lambda c: c.update({"gateway_query_count": True}),
        lambda c: c.update({"routing_coverage_complete": 1}),
        lambda c: c.update({"bucket_index": False}),
        lambda c: c.update({"evaluated_at_utc": s0}),
        lambda c: c["monitor_heartbeats"].pop(),
        lambda c: c["monitor_heartbeats"][1].update({"monitor_ref": c["monitor_heartbeats"][0]["monitor_ref"]}),
        lambda c: c["monitor_heartbeats"][1].update({"heartbeat_at_utc": c["bucket_end_at_utc"]}),
        lambda c: c["retired_read_call_observations"][0].update({"direct_call_count": 2}),
    ):
        bad = _ret_bucket_core(1); mut(bad)
        with pytest.raises(ClosedValidationError):
            RetirementHourBucket.from_dict({**bad, "integrity": _integrity(signed=False)})


def test_retirement_verification_record_and_migration_completion() -> None:
    _check_envelope_basics(RetirementVerificationRecord, _ret_ver_core())
    ver = RetirementVerificationRecord.from_dict(_sign(_ret_ver_core()), require_signed=True)
    _expect(ver.bucket_count == 168 and ver.gap_count == 0 and len(ver.bucket_locators) == 168, "168 buckets")
    for mut in (lambda c: c["bucket_locators"].pop(), lambda c: c["bucket_locators"].append(_loc(RETIREMENT_HOUR_BUCKET_SCHEMA, tag="extra-b")), lambda c: c["bucket_locators"].__setitem__(5, c["bucket_locators"][0]), lambda c: c.update({"bucket_count": 167}), lambda c: c.update({"gap_count": 1}), lambda c: c.update({"gap_count": False}), lambda c: c.update({"coverage_start_at_utc": _T_ISSUED}), lambda c: c.update({"coverage_end_at_utc": _T_EFF}), lambda c: c.update({"completed_at_utc": _T_EFF})):
        bad = _ret_ver_core(); mut(bad)
        with pytest.raises(ClosedValidationError):
            RetirementVerificationRecord.from_dict({**bad, "integrity": _integrity(signed=False)})
    _expect(len(MigrationCompletionRecord.CORE_KEYS) == 35, "35 core keys on migration completion record")
    _check_envelope_basics(MigrationCompletionRecord, _completion_core())
    for dig_key in ("legacy_seam_release_digest", "readiness_attestation_digest", "cutover_execution_result_digest", "stabilization_period_completion_record_digest", "stabilization_retention_root_set_head_digest", "retirement_execution_result_digest", "legacy_read_endpoint_inventory_digest", "retirement_verification_record_digest"):
        with pytest.raises(ClosedValidationError):
            MigrationCompletionRecord.from_dict({**_completion_core(), dig_key: _SHA_D, "integrity": _integrity(signed=False)})
    with pytest.raises(ClosedValidationError):
        MigrationCompletionRecord.from_dict({**_completion_core(), "readiness_manifest_digest": "bad", "integrity": _integrity(signed=False)})
