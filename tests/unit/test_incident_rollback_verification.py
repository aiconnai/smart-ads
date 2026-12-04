"""Unit tests for post-cutover incident-rollback result and receipt verifiers (S16 Wave 2B)."""
from __future__ import annotations

import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import smart_ads.application as app_pkg
from smart_ads.application import incident_rollback_verification as irv
from smart_ads.application.incident_rollback_verification import (
    S16_INCIDENT_ROLLBACK_ROLE_KEYS,
    verify_incident_rollback_receipt,
    verify_incident_rollback_result,
)
from smart_ads.contracts import (
    ArtifactLocator,
    ConsumerDeploymentReadback,
    IncidentRollbackReceipt,
    IncidentRollbackResult,
    IncidentRollbackTarget,
    RollbackQueryLog,
    canonicalize_jcs,
)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
    sort_artifact_locators,
)
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord,
    FeatureFlagReadbackRecord,
    RollbackDrainRecord,
    RollbackToggleEvent,
)
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord, jcs_id_set_digest
from smart_ads.contracts.consumer import ConsumerFeatureFlagContract, ReadEntrypointSelector, TripartiteGitArtifactRef
from smart_ads.domain.capabilities import CapabilityInvalidationTransition
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations
from tests.unit import test_rollback_verification as rbt
from tests.unit import test_stabilization_verification as stv

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
# Cutover at 2026-12-01T10:15:30.123456Z; incident rollback starts at 2026-12-01T15:00:00.000000Z.
_T_TOG_MS = int((datetime.datetime(2026, 12, 1, 15, 0, 0, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1000)
_CUTOVER_TS, _HEX40, _SHA_B, _SHA_C = stv._CUTOVER_TS, stv._HEX40, stv._SHA_B, stv._SHA_C
s16_keys = stv.s16_keys


def _ms_iso(ms: int) -> str:
    return (_EPOCH + datetime.timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _build_ff(store: Any, keys: Any, reg_loc: ArtifactLocator, refs: dict[str, ArtifactLocator]) -> tuple[ArtifactLocator, TripartiteGitArtifactRef, TripartiteGitArtifactRef]:
    adp_sha = store.put_bytes(b"# smart_ads adapter\n").split(":", 1)[1]
    flg_sha = store.put_bytes(b"# smart_ads flag\n").split(":", 1)[1]
    adp = TripartiteGitArtifactRef("adapters/smart_ads.py", "a" * 40, adp_sha, stv._loc("smart_ads/git_artifact_provenance/v1", "ga"))
    flg = TripartiteGitArtifactRef("flags/smart_ads.py", "b" * 40, flg_sha, stv._loc("smart_ads/git_artifact_provenance/v1", "gf"))
    alg = AlgorithmProvenanceIdentity(
        "algorithm:consumer-routing-verifier", "1.0.0", stv._loc("smart_ads/git_artifact_provenance/v1", "grv"),
        CONSUMER_REPOSITORY, _HEX40, "tools/routing.py", "d" * 40, "sha256:" + "9" * 64, "cpython-3.12", ConsumerFeatureFlagContract.SCHEMA,
    )
    ff = ConsumerFeatureFlagContract(
        refs["run"], CONSUMER_REPOSITORY, _HEX40, adp, flg, "smart_ads_live_read_enabled", False, "/legacy", "/ibvi-ads",
        (ReadEntrypointSelector("get_ads", "smart_ads.queries.get_ad_performance_v1"),), alg, refs["dg"],
    )
    return stv._sign_put(store, keys, reg_loc, ff.to_dict(), "consumer_routing_verifier"), adp, flg


def _put_readback(
    w: SimpleNamespace, tag: str, ts_ms: int, *, disabled_route: str = "/legacy", commit_sha: str = _HEX40,
    clk_loc: ArtifactLocator | None = None, captured_iso: str | None = None,
) -> ArtifactLocator:
    clk = stv._make_clk(w.store, w.keys, w.reg_loc, f"rbk-{tag}", ts_ms * 1000) if clk_loc is None else clk_loc
    adp, flg = w._adp_ref, w._flg_ref
    alg = AlgorithmProvenanceIdentity(
        "algorithm:consumer-readback-capture", "1.0.0", stv._loc("smart_ads/git_artifact_provenance/v1", "cap"),
        CONSUMER_REPOSITORY, commit_sha, "tools/capture.py", "c" * 40, "sha256:" + "8" * 64,
        "cpython-3.12", ConsumerDeploymentReadback.SCHEMA,
    )
    rb = ConsumerDeploymentReadback(
        w.run_loc, CONSUMER_REPOSITORY, commit_sha, w.dep_loc, "rel-s16-01", "sha256:" + "f" * 64,
        clk, captured_iso or _ms_iso(ts_ms), alg, "sha256:" + "7" * 64, adp, f"cell-object:{adp.file_content_sha256}",
        flg, f"cell-object:{flg.file_content_sha256}", "smart_ads_live_read_enabled", False, disabled_route, "/ibvi-ads",
        w.ff_loc, w.ff_loc.content_digest, w.dg_loc, w.dg_loc.content_digest,
    )
    return stv._sign_put(w.store, w.keys, w.reg_loc, rb.to_dict(), "hermes_deployment_surface_verifier")


def _put_events(w: SimpleNamespace, auth_loc: ArtifactLocator, pre_loc: ArtifactLocator, *,
                drain_delta_ms: int = 200, mode: str = "incident_rollback",
                tog_center_off: int = 0, drn_center_off: int = 0, ack_delta_ms: int = 100) -> dict[str, ArtifactLocator]:
    tog_ms, ack_ms, drn_ms, rbk_ms = _T_TOG_MS, _T_TOG_MS + ack_delta_ms, _T_TOG_MS + drain_delta_ms, _T_TOG_MS + drain_delta_ms + 100
    c = {k: stv._make_clk(w.store, w.keys, w.reg_loc, f"ev-{k}", ms * 1000)
         for k, ms in (("tog", tog_ms + tog_center_off), ("ack", ack_ms), ("drn", drn_ms + drn_center_off), ("rbk", rbk_ms))}
    common = {"migration_run_context_locator": w.run_loc.to_dict(), "rollback_mode": mode}
    tog = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": RollbackToggleEvent.SCHEMA, **common, "authorization_locator": auth_loc.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "target_flag_enabled": False, "routing_target": "/ibvi-ads",
        "boundary_query_ids": ["b-000"], "toggled_at_utc": _ms_iso(tog_ms), "toggle_epoch_ms": tog_ms,
        "clock_attestation_locator": c["tog"].to_dict(),
    }, "toggle_executor")
    ack = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": FeatureFlagAckRecord.SCHEMA, **common, "toggle_event_locator": tog.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": False, "routing_target": "/ibvi-ads",
        "observed_boundary_query_ids": ["b-000"], "acked_at_utc": _ms_iso(ack_ms), "ack_epoch_ms": ack_ms,
        "clock_attestation_locator": c["ack"].to_dict(),
    }, "hermes_runtime")
    drn = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": RollbackDrainRecord.SCHEMA, **common, "toggle_event_locator": tog.to_dict(),
        "drained_query_ids": ["b-000", "g-001"], "all_inflight_drained": True,
        "drained_at_utc": _ms_iso(drn_ms), "drain_epoch_ms": drn_ms,
        "clock_attestation_locator": c["drn"].to_dict(),
    }, "routing_runtime")
    rbk = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": FeatureFlagReadbackRecord.SCHEMA, **common, "drain_record_locator": drn.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": False, "routing_target": "/ibvi-ads",
        "post_drain_confirmed": True, "readback_at_utc": _ms_iso(rbk_ms), "readback_epoch_ms": rbk_ms,
        "clock_attestation_locator": c["rbk"].to_dict(),
    }, "hermes_runtime")
    return {"tog": tog, "ack": ack, "drn": drn, "rbk": rbk, "pre": pre_loc}


def _put_query_log(w: SimpleNamespace, tog_loc: ArtifactLocator, *, duplicate: bool = False,
                   b_comp_off_ms: int = 150, g_comp_off_ms: int = 50) -> ArtifactLocator:
    entries = [
        {"query_id": "g-000", "dispatch_epoch_ms": _T_TOG_MS - 5000, "completion_epoch_ms": _T_TOG_MS - 4990,
         "route": "gateway", "latency_ms": 10, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "g-001", "dispatch_epoch_ms": _T_TOG_MS - 200, "completion_epoch_ms": _T_TOG_MS + g_comp_off_ms,
         "route": "gateway", "latency_ms": 200 + g_comp_off_ms, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "b-000", "dispatch_epoch_ms": _T_TOG_MS + 50, "completion_epoch_ms": _T_TOG_MS + b_comp_off_ms,
         "route": "legacy", "latency_ms": b_comp_off_ms - 50, "status": "ok", "observed_flag_enabled": False, "boundary_member": True},
        {"query_id": "l-000", "dispatch_epoch_ms": _T_TOG_MS + 500, "completion_epoch_ms": _T_TOG_MS + 510,
         "route": "legacy", "latency_ms": 10, "status": "ok", "observed_flag_enabled": False, "boundary_member": False},
    ]
    if duplicate:
        entries.insert(1, dict(entries[0]))
    entries.sort(key=lambda e: (e["query_id"].encode("utf-8"), e["dispatch_epoch_ms"]))
    clk = stv._make_clk(w.store, w.keys, w.reg_loc, "qlog", (_T_TOG_MS + 600) * 1000)
    return stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": RollbackQueryLog.SCHEMA, "migration_run_context_locator": w.run_loc.to_dict(),
        "rollback_mode": "incident_rollback", "toggle_event_locator": tog_loc.to_dict(),
        "entries": entries, "log_captured_at_utc": _ms_iso(_T_TOG_MS + 600),
        "clock_attestation_locator": clk.to_dict(),
        "log_entries_digest": rbt.jcs_sha256(entries),
    }, "rollback_verifier")


def _put_prestate(w: SimpleNamespace, mode: str, *, flag_probe_ms: int | None = None, fb_probe_ms: int | None = None) -> ArtifactLocator:
    pre_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "pre", (_T_TOG_MS - 30_000) * 1000)
    f_ms = (_T_TOG_MS - 31_000) if flag_probe_ms is None else flag_probe_ms
    b_ms = (_T_TOG_MS - 31_000) if fb_probe_ms is None else fb_probe_ms
    f_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "prb-f", f_ms * 1000)
    b_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "prb-b", b_ms * 1000)
    return stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": RollbackPrestateRecord.SCHEMA, "migration_run_context_locator": w.run_loc.to_dict(),
        "rollback_mode": mode, "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": _HEX40,
        "consumer_deployment_readback_locator": w.rb_loc.to_dict(), "consumer_deployment_readback_digest": w.rb_loc.content_digest,
        "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "routing_target": "/ibvi-ads",
        "flag_readback_probe": {"flag_key": "smart_ads_live_read_enabled", "observed_enabled": True, "routing_target": "/ibvi-ads",
                                "probed_at_utc": _ms_iso(f_ms), "probe_clock_attestation_locator": f_clk.to_dict()},
        "fallback_health_probe": {"probe_target": "legacy_fallback", "healthy": True, "http_status": 200, "probe_latency_ms": 5,
                                  "probed_at_utc": _ms_iso(b_ms), "probe_clock_attestation_locator": b_clk.to_dict()},
        "recorded_at_utc": _ms_iso(_T_TOG_MS - 30_000), "clock_attestation_locator": pre_clk.to_dict(),
    }, "rollback_verifier")


def _put_inc_chain(
    w: SimpleNamespace, subj: dict[str, Any], disqs: tuple[ArtifactLocator, ...], pre_loc: ArtifactLocator,
    *, auth_role: str, nonce: str, drain_delta_ms: int, mode: str, extra_pred: bool,
    tog_center_off: int = 0, drn_center_off: int = 0, ack_delta_ms: int = 100,
) -> tuple[ArtifactLocator, ArtifactLocator, dict[str, ArtifactLocator]]:
    preds = [w.cut_proof, w.cut_loc, pre_loc, *disqs] + ([w.ff_loc] if extra_pred else [])
    base = {"migration_run_context_locator": w.run_loc.to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}
    auth_loc = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:inc-01", "subject": subj,
        "parameters_digest": _SHA_C, "predecessor_locators": [p.to_dict() for p in sort_artifact_locators(preds, field_name="p")],
        "approving_principal_ref": "principal:inc-01", "single_use_nonce": nonce,
        "issued_at_utc": _ms_iso(_T_TOG_MS - 20_000), "valid_until_utc": _ms_iso(_T_TOG_MS + 600_000),
    }, auth_role)
    evs = _put_events(w, auth_loc, pre_loc, drain_delta_ms=drain_delta_ms, mode=mode,
                      tog_center_off=tog_center_off, drn_center_off=drn_center_off, ack_delta_ms=ack_delta_ms)
    res_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "res", (_T_TOG_MS + drain_delta_ms + 150) * 1000)
    s_no = {k: v for k, v in subj.items() if k != "subject_kind"}
    res_loc = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": IncidentRollbackResult.SCHEMA, "incident_rollback_result_id": "inc-res-01", **s_no,
        "toggle_event_locator": evs["tog"].to_dict(), "feature_flag_ack_locator": evs["ack"].to_dict(),
        "rollback_drain_locator": evs["drn"].to_dict(), "feature_flag_readback_locator": evs["rbk"].to_dict(),
        "final_flag_enabled": False,
        "effective_legacy_path_transition_at_utc": _ms_iso(_T_TOG_MS + drain_delta_ms + 50),
        "completed_at_utc": _ms_iso(_T_TOG_MS + drain_delta_ms + 150), "clock_attestation_locator": res_clk.to_dict(),
    }, "rollback_executor")
    link = {"authorization_locator": auth_loc.to_dict(), "single_use_nonce": nonce, "subject": subj}
    resv = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "reservation_id": "resv:inc-01",
        "authorization_receipt_digest": auth_loc.content_digest, "reservation_status": "consumed",
        "in_doubt_reason": None, "reserved_at_utc": _ms_iso(_T_TOG_MS - 10_000),
    }, "reservation_service")
    exe = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": ExecutionReceipt.SCHEMA, **base, **link, "execution_id": "exec:inc-01", "reservation_locator": resv.to_dict(),
        "execution_status": "succeeded", "action_result_locator": res_loc.to_dict(), "executed_at_utc": _ms_iso(_T_TOG_MS + drain_delta_ms + 200),
    }, "rollback_executor")
    cons = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:inc-01",
        "authorization_locator": auth_loc.to_dict(), "authorization_receipt_digest": auth_loc.content_digest,
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "single_use_nonce": nonce,
        "consumption_status": "consumed", "consumed_at_utc": _ms_iso(_T_TOG_MS + drain_delta_ms + 250),
    }, "consumption_ledger")
    proof_loc = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:inc-01", "authorization_locator": auth_loc.to_dict(),
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
        "action_result_locator": res_loc.to_dict(), "verified_at_utc": _ms_iso(_T_TOG_MS + drain_delta_ms + 300),
    }, "readiness_builder")
    return res_loc, proof_loc, evs


def _put_disq(
    w: SimpleNamespace, *, cap_invalidation: bool, healthy_bucket: bool,
    fixture_cap: bool = False, alt_head: bool = False,
) -> ArtifactLocator:
    if not cap_invalidation:
        return stv._make_bucket_wide_clk(w, 2, healthy=healthy_bucket, suffix="disq")
    old_snap = stv._loc("smart_ads/private_registry_snapshot/v1", "old-snap")
    new_snap = stv._loc("smart_ads/private_registry_snapshot/v1", "new-snap")
    head = None if fixture_cap else (stv._loc("smart_ads/live_certification_head/v1", "other-head") if alt_head else w.head_loc)
    inv = CapabilityInvalidationTransition(
        "transition:cap-01", "cap:provider-read", old_snap, old_snap.content_digest,
        "fixture_certified" if fixture_cap else "live_certified",
        new_snap, new_snap.content_digest, "invalidated",
        "invalidate_fixture_certified" if fixture_cap else "invalidate_live_certified",
        (stv._loc("smart_ads/stabilization_hour_bucket/v1", "ev"),), head, "latency_breach",
        "principal:cap-auth", stv._iso_us((_T_TOG_MS - 60_000) * 1000, secs=True), 1,
    )
    return stv._sign_put(w.store, w.keys, w.reg_loc, inv.to_dict(), "cap_auth")


def _put_receipt(
    w: SimpleNamespace, disqs: tuple[ArtifactLocator, ...], pre_loc: ArtifactLocator,
    evs: dict[str, ArtifactLocator], res_loc: ArtifactLocator, proof_loc: ArtifactLocator,
    *, drain_delta_ms: int, duplicate_log: bool, b_comp_off_ms: int = 150, g_comp_off_ms: int = 50,
    final_legacy_route: str = "/legacy",
) -> ArtifactLocator:
    qlog = _put_query_log(w, evs["tog"], duplicate=duplicate_log, b_comp_off_ms=b_comp_off_ms, g_comp_off_ms=g_comp_off_ms)
    final_rb = _put_readback(w, "final", _T_TOG_MS + drain_delta_ms + 500, disabled_route=final_legacy_route)
    rcpt_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "rcpt", (_T_TOG_MS + 900) * 1000)
    return stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": IncidentRollbackReceipt.SCHEMA, "incident_rollback_receipt_id": "inc-rcpt-01",
        "migration_run_context_locator": w.run_loc.to_dict(), "cutover_effect_proof_locator": w.cut_proof.to_dict(),
        "cutover_execution_result_locator": w.cut_loc.to_dict(), "cutover_execution_result_digest": w.cut_loc.content_digest,
        "tripartite_cutover_digest": w.tri_digest, "effective_cutover_at_utc": _CUTOVER_TS,
        "disqualifying_evidence_locators": [d.to_dict() for d in disqs],
        "rollback_prestate_locator": pre_loc.to_dict(), "rollback_toggle_event_locator": evs["tog"].to_dict(),
        "feature_flag_ack_locator": evs["ack"].to_dict(), "rollback_drain_locator": evs["drn"].to_dict(),
        "feature_flag_readback_locator": evs["rbk"].to_dict(), "rollback_query_log_locator": qlog.to_dict(),
        "incident_rollback_result_locator": res_loc.to_dict(), "incident_rollback_effect_proof_locator": proof_loc.to_dict(),
        "final_legacy_readback_locator": final_rb.to_dict(), "final_legacy_readback_digest": final_rb.content_digest,
        "gateway_id_set_digest": jcs_id_set_digest(("g-000", "g-001")),
        "transition_probe_id_set_digest": jcs_id_set_digest(("b-000",)),
        "legacy_id_set_digest": jcs_id_set_digest(("l-000",)),
        "injected_id_set_digest": jcs_id_set_digest(("b-000", "g-000", "g-001", "l-000")),
        "completed_id_set_digest": jcs_id_set_digest(("b-000", "g-000", "g-001", "l-000")),
        "gateway_success_count": 2, "legacy_success_count": 1, "transition_probe_count": 1,
        "transition_duration_ms": drain_delta_ms, "final_flag_enabled": False, "write_plane_and_ibvi_ads_preserved": True,
        "missing_count": 0, "duplicate_count": 0, "disallowed_route_count": 0, "error_count": 0,
        "effective_legacy_path_transition_at_utc": _ms_iso(_T_TOG_MS + drain_delta_ms + 50),
        "completed_at_utc": _ms_iso(_T_TOG_MS + 900), "clock_attestation_locator": rcpt_clk.to_dict(),
    }, "rollback_verifier")


def _build_incident(
    keys: dict[str, rbt._Key], *, healthy_bucket: bool = False, cap_invalidation: bool = False,
    fixture_cap: bool = False, alt_head: bool = False, auth_role: str = "incident_rollback_authorizer",
    nonce: str = "nonce-inc-0001", drain_delta_ms: int = 200, mode: str = "incident_rollback",
    duplicate_log: bool = False, extra_pred: bool = False, cut_digest: str | None = None,
    cut_ts: str = _CUTOVER_TS, flag_probe_ms: int | None = None, fb_probe_ms: int | None = None,
    tog_center_off: int = 0, drn_center_off: int = 0, ack_delta_ms: int = 100, b_comp_off_ms: int = 150,
    g_comp_off_ms: int = 50, final_legacy_route: str = "/legacy", cut_rb_commit: str = _HEX40,
    cut_rb_stale_own: bool = False, dep_release_id: str = "rel-s16-01",
) -> SimpleNamespace:
    w = stv._make_cutover_base(keys, build_ff=_build_ff, dep_release_id=dep_release_id)
    rb_clk, cap_iso = None, None
    if cut_rb_stale_own:
        pre_up = stv._T_CUT_US + 10_000
        clk_doc = ClockAttestation("clock:rbk-own", stv._iso_us(pre_up), 900, stv._iso_us(pre_up - 299_133_456, secs=True),
                                   stv._iso_us(pre_up + 60_866_544, secs=True), 600).to_dict()
        rb_clk, cap_iso = stv._sign_put(w.store, keys, w.reg_loc, clk_doc, "clock"), stv._iso_us(pre_up)
    w.rb_loc = _put_readback(w, "cut", stv._T_CUT_US // 1000 - 20_000, commit_sha=cut_rb_commit, clk_loc=rb_clk, captured_iso=cap_iso)
    w.cut_core["consumer_deployment_readback_locator"] = w.rb_loc.to_dict()
    w.cut_core["consumer_deployment_readback_digest"] = w.rb_loc.content_digest
    w.cut_loc = stv._sign_put(w.store, keys, w.reg_loc, w.cut_core, "cutover_executor")
    w.cut_proof = stv._add_cutover_effect(w)
    disq_loc = _put_disq(w, cap_invalidation=cap_invalidation, healthy_bucket=healthy_bucket,
                         fixture_cap=fixture_cap, alt_head=alt_head)
    disqs = sort_artifact_locators((disq_loc,), field_name="disq")
    pre_loc = _put_prestate(w, mode, flag_probe_ms=flag_probe_ms, fb_probe_ms=fb_probe_ms)
    subj = IncidentRollbackTarget(
        "incident_rollback_target", w.run_loc, w.cut_proof, w.cut_loc, w.cut_loc.content_digest,
        w.tri_digest if cut_digest is None else cut_digest, cut_ts, disqs, pre_loc, CONSUMER_REPOSITORY, _HEX40,
        w.rb_loc, w.rb_loc.content_digest, w.ff_loc, w.dg_loc, "smart_ads_live_read_enabled", "/ibvi-ads", True,
    ).to_dict()
    res_loc, proof_loc, evs = _put_inc_chain(
        w, subj, disqs, pre_loc, auth_role=auth_role, nonce=nonce, drain_delta_ms=drain_delta_ms,
        mode=mode, extra_pred=extra_pred, tog_center_off=tog_center_off, drn_center_off=drn_center_off,
        ack_delta_ms=ack_delta_ms,
    )
    rcpt_loc = _put_receipt(w, disqs, pre_loc, evs, res_loc, proof_loc, drain_delta_ms=drain_delta_ms,
                            duplicate_log=duplicate_log, b_comp_off_ms=b_comp_off_ms,
                            g_comp_off_ms=g_comp_off_ms, final_legacy_route=final_legacy_route)
    roles = {role: keys[role].key_id for role in S16_INCIDENT_ROLLBACK_ROLE_KEYS}
    return SimpleNamespace(w=w, res_loc=res_loc, proof_loc=proof_loc, rcpt_loc=rcpt_loc, roles=roles, keys=keys)


def test_module_hygiene_and_exports() -> None:
    src = Path(irv.__file__)
    _expect(not scan_pure_layer_ast_violations(src.read_text(encoding="utf-8"), filename=str(src)), "application purity")
    expect_line_budgets(src, Path(__file__))
    expect_no_asserts(src, Path(__file__))
    for sym in ("verify_incident_rollback_result", "verify_incident_rollback_receipt", "S16_INCIDENT_ROLLBACK_ROLE_KEYS"):
        _expect(sym in app_pkg.__all__ and hasattr(app_pkg, sym), f"{sym} exported")


def test_incident_rollback_result_and_receipt_pass(s16_keys: dict[str, rbt._Key]) -> None:
    inc = _build_incident(s16_keys)
    ids = ("b-000", "g-000", "g-001", "l-000")
    r1 = verify_incident_rollback_result(
        store=inc.w.store, effect_proof_locator=inc.proof_loc, incident_rollback_result_locator=inc.res_loc,
        role_key_ids=inc.roles, signature_verifier=inc.w.verifier, expected_clock_key_id=s16_keys["clock"].key_id,
    )
    r2 = verify_incident_rollback_receipt(
        store=inc.w.store, receipt_locator=inc.rcpt_loc, observed_injected_query_ids=ids, role_key_ids=inc.roles,
        signature_verifier=inc.w.verifier, expected_clock_key_id=s16_keys["clock"].key_id,
    )
    _expect(r1.role_keys_pinned and r2.final_legacy_readback.live_default_enabled is False, "result & receipt PASS")
    stv._raises("injected vs completed", lambda: verify_incident_rollback_receipt(
        store=inc.w.store, receipt_locator=inc.rcpt_loc, observed_injected_query_ids=(*ids, "l-missing"),
        role_key_ids=inc.roles, signature_verifier=inc.w.verifier, expected_clock_key_id=s16_keys["clock"].key_id,
    ))


def test_incident_rollback_capability_invalidation_and_negatives(s16_keys: dict[str, rbt._Key]) -> None:
    clk_key, ids = s16_keys["clock"].key_id, ("b-000", "g-000", "g-001", "l-000")
    cap_inc = _build_incident(s16_keys, cap_invalidation=True)
    ok_cap = verify_incident_rollback_receipt(
        store=cap_inc.w.store, receipt_locator=cap_inc.rcpt_loc, observed_injected_query_ids=ids,
        role_key_ids=cap_inc.roles, signature_verifier=cap_inc.w.verifier, expected_clock_key_id=clk_key,
        expected_capability_registry_key_id=s16_keys["cap_auth"].key_id,
    )
    _expect(ok_cap.role_keys_pinned, "capability invalidation incident rollback PASS")
    stv._raises("expected_capability_registry_key_id", lambda: verify_incident_rollback_result(
        store=cap_inc.w.store, effect_proof_locator=cap_inc.proof_loc, incident_rollback_result_locator=cap_inc.res_loc,
        role_key_ids=cap_inc.roles, signature_verifier=cap_inc.w.verifier, expected_clock_key_id=clk_key,
    ))
    for bad_key in (clk_key, cap_inc.roles["rollback_verifier"]):
        stv._raises("must be distinct", lambda bk=bad_key: verify_incident_rollback_result(
            store=cap_inc.w.store, effect_proof_locator=cap_inc.proof_loc, incident_rollback_result_locator=cap_inc.res_loc,
            role_key_ids=cap_inc.roles, signature_verifier=cap_inc.w.verifier, expected_clock_key_id=clk_key,
            expected_capability_registry_key_id=bk,
        ))
    for label, kw in (
        ("retire live_certified", {"cap_invalidation": True, "fixture_cap": True}),
        ("disqualifying_evidence[0].head", {"cap_invalidation": True, "alt_head": True}),
        ("healthy non-drifting bucket", {"healthy_bucket": True}),
        ("authorization", {"auth_role": "cutover_authorizer"}),
        ("rollback_mode", {"mode": "rollback_test"}),
        ("500 ms", {"drain_delta_ms": 490}),
        ("duplicate query_id", {"duplicate_log": True}),
        ("unexpected predecessor", {"extra_pred": True}),
        ("tripartite_cutover_digest", {"cut_digest": "sha256:" + "d" * 64}),
        ("effective_cutover_at_utc", {"cut_ts": "2026-12-01T10:15:29.123456Z"}),
        ("flag_readback_probe.probed_at_utc", {"flag_probe_ms": stv._T_CUT_US // 1000 - 1_000}),
        ("fallback_health_probe.probed_at_utc", {"fb_probe_ms": _T_TOG_MS - 2 * 3_600_000}),
        ("500 ms", {"drain_delta_ms": 470, "tog_center_off": -10, "drn_center_off": 10}),
        ("chronology violated", {"ack_delta_ms": 185}),
        ("drain_clock lower bound", {"b_comp_off_ms": 195}),
    ):
        bad = _build_incident(s16_keys, **kw)
        cap_id = s16_keys["cap_auth"].key_id if kw.get("cap_invalidation") else None
        fn = (
            (lambda: verify_incident_rollback_receipt(store=bad.w.store, receipt_locator=bad.rcpt_loc,
                                                      observed_injected_query_ids=ids, role_key_ids=bad.roles,
                                                      signature_verifier=bad.w.verifier, expected_clock_key_id=clk_key))
            if label in ("duplicate query_id", "drain_clock lower bound")
            else (lambda: verify_incident_rollback_result(store=bad.w.store, effect_proof_locator=bad.proof_loc,
                                                            incident_rollback_result_locator=bad.res_loc,
                                                            role_key_ids=bad.roles, signature_verifier=bad.w.verifier,
                                                            expected_clock_key_id=clk_key, expected_capability_registry_key_id=cap_id))
        )
        stv._raises(label, fn)


def test_incident_rollback_ambiguous_inflight_and_disabled_route_negatives(s16_keys: dict[str, rbt._Key]) -> None:
    clk_key, ids = s16_keys["clock"].key_id, ("b-000", "g-000", "g-001", "l-000")
    for label, kw in (
        ("ambiguous completion in [tog - m_tog, tog + m_tog]", {"g_comp_off_ms": 0}),
        ("ambiguous completion in [tog - m_tog, tog + m_tog]", {"g_comp_off_ms": 30}),
        ("live_disabled_legacy_route", {"final_legacy_route": "/other"}),
        ("cutover_readback.consumer_commit_sha", {"cut_rb_commit": "b" * 40}),
        ("cutover_readback: capture age exceeds max_capture_age_seconds", {"cut_rb_stale_own": True}),
        ("deployed_release_id", {"dep_release_id": "rel-s16-slot8"}),
    ):
        bad = _build_incident(s16_keys, **kw)
        stv._raises(label, lambda b=bad: verify_incident_rollback_receipt(
            store=b.w.store, receipt_locator=b.rcpt_loc, observed_injected_query_ids=ids,
            role_key_ids=b.roles, signature_verifier=b.w.verifier, expected_clock_key_id=clk_key,
        ))
    miss = _build_incident(s16_keys)
    miss.w.store._blobs.pop(f"cell-object:{miss.w._adp_ref.file_content_sha256}")
    stv._raises("missing", lambda: verify_incident_rollback_receipt(
        store=miss.w.store, receipt_locator=miss.rcpt_loc, observed_injected_query_ids=ids,
        role_key_ids=miss.roles, signature_verifier=miss.w.verifier, expected_clock_key_id=clk_key,
    ))
    miss_clk = _build_incident(s16_keys)
    cut_rb_loc = ArtifactLocator.from_dict(miss_clk.w.cut_core["consumer_deployment_readback_locator"])
    miss_clk.w.store._blobs.pop(miss_clk.w.store.get_json_artifact(cut_rb_loc)["clock_attestation_locator"]["object_ref"])
    stv._raises("missing", lambda: verify_incident_rollback_receipt(
        store=miss_clk.w.store, receipt_locator=miss_clk.rcpt_loc, observed_injected_query_ids=ids,
        role_key_ids=miss_clk.roles, signature_verifier=miss_clk.w.verifier, expected_clock_key_id=clk_key,
    ))
