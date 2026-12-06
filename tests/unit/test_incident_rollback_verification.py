"""Unit tests for post-cutover incident-rollback result and receipt verifiers (S16 Wave 2B)."""
from __future__ import annotations

from dataclasses import replace
import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import smart_ads.application as app_pkg
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore, InMemoryCellObjectStore
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.application import incident_rollback_verification as irv
from smart_ads.application.admission import admit_collection
from smart_ads.application.incident_rollback_verification import S16_INCIDENT_ROLLBACK_ROLE_KEYS, verify_incident_rollback_receipt, verify_incident_rollback_result
from smart_ads.application.readiness_attestation_verification import verify_manifest_deployment_config_slot
from smart_ads.application.readiness_manifest_slots import S15CheckContext
from smart_ads.application.readiness_manifest_verification import compute_manifest_derived_digests
from smart_ads.contracts import (
    ArtifactLocator, ClosedValidationError, IbviAdsDelegationContract, IncidentRollbackReceipt, IncidentRollbackResult, IncidentRollbackTarget, MigrationManifest, OperationalReadProofSet, RollbackQueryLog,
)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, sort_artifact_locators
from smart_ads.contracts.jcs import jcs_sha256
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord, jcs_id_set_digest
from smart_ads.contracts.schemas import AdmittedCollection
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA
from smart_ads.domain.capabilities import CapabilityInvalidationTransition
from smart_ads.domain.registry import AuthorizedScopeRelation, DriverCapabilityEntry, PrivateRegistrySnapshot, RegistryBinding
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations
from tests.unit import test_rollback_verification as rbt
from tests.unit import test_stabilization_verification as stv
from tests.unit._s16_readiness_fixtures import cutover_driver_cap_scope, make_changed_fp_recert_head, make_failing_collection_result, rewire_cut_effect, rewire_dep_slot, rewire_from_manifest, s16_pins, seed_s15_cutover_world

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_T_TOG_MS = int((datetime.datetime(2026, 12, 1, 15, 0, 0, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1000)
_CUTOVER_TS, _HEX40, _SHA_C = stv._CUTOVER_TS, stv._HEX40, stv._SHA_C
s16_keys, s15_base = stv.s16_keys, stv.s15_base
def _ms_iso(ms: int) -> str:
    return (_EPOCH + datetime.timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
def _put_readback(
    w: SimpleNamespace, tag: str, ts_ms: int, *, disabled_route: str | None = None,
    commit_sha: str | None = None, clk_loc: ArtifactLocator | None = None, captured_iso: str | None = None,
) -> ArtifactLocator:
    clk = stv._make_clk(w.store, w.keys, w.reg_loc, f"rbk-{tag}", ts_ms * 1000) if clk_loc is None else clk_loc
    rb = replace(
        w.rb_s, consumer_commit_sha=commit_sha or w.c_sha, clock_attestation_locator=clk,
        captured_at_utc=captured_iso or _ms_iso(ts_ms),
        live_disabled_legacy_route=disabled_route or w.disabled_legacy_route,
        capture_replay_digest="", integrity=None,
    )
    return stv._sign_put(w.store, w.keys, w.reg_loc, rb.to_dict(), "hermes_deployment_surface_verifier")
def _put_events(w: SimpleNamespace, auth_loc: ArtifactLocator, pre_loc: ArtifactLocator, *,
                drain_delta_ms: int = 200, mode: str = "incident_rollback",
                tog_center_off: int = 0, drn_center_off: int = 0, ack_delta_ms: int = 100) -> dict[str, ArtifactLocator]:
    tog_ms, ack_ms, drn_ms, rbk_ms = _T_TOG_MS, _T_TOG_MS + ack_delta_ms, _T_TOG_MS + drain_delta_ms, _T_TOG_MS + drain_delta_ms + 100
    c = {k: stv._make_clk(w.store, w.keys, w.reg_loc, f"ev-{k}", ms * 1000)
         for k, ms in (("tog", tog_ms + tog_center_off), ("ack", ack_ms), ("drn", drn_ms + drn_center_off), ("rbk", rbk_ms))}
    common = {"migration_run_context_locator": w.run_loc.to_dict(), "rollback_mode": mode}
    fk, rt = w.flag_key, w.routing_target
    tog = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": RollbackToggleEvent.SCHEMA, **common, "authorization_locator": auth_loc.to_dict(),
        "flag_key": fk, "target_flag_enabled": False, "routing_target": rt,
        "boundary_query_ids": ["b-000"], "toggled_at_utc": _ms_iso(tog_ms), "toggle_epoch_ms": tog_ms,
        "clock_attestation_locator": c["tog"].to_dict(),
    }, "toggle_executor")
    ack = stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": FeatureFlagAckRecord.SCHEMA, **common, "toggle_event_locator": tog.to_dict(),
        "flag_key": fk, "observed_flag_enabled": False, "routing_target": rt,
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
        "flag_key": fk, "observed_flag_enabled": False, "routing_target": rt,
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
        "clock_attestation_locator": clk.to_dict(), "log_entries_digest": rbt.jcs_sha256(entries),
    }, "rollback_verifier")


def _put_prestate(w: SimpleNamespace, mode: str, *, flag_probe_ms: int | None = None, fb_probe_ms: int | None = None) -> ArtifactLocator:
    pre_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "pre", (_T_TOG_MS - 30_000) * 1000)
    f_ms = (_T_TOG_MS - 31_000) if flag_probe_ms is None else flag_probe_ms
    b_ms = (_T_TOG_MS - 31_000) if fb_probe_ms is None else fb_probe_ms
    f_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "prb-f", f_ms * 1000)
    b_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "prb-b", b_ms * 1000)
    return stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": RollbackPrestateRecord.SCHEMA, "migration_run_context_locator": w.run_loc.to_dict(),
        "rollback_mode": mode, "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": w.c_sha,
        "consumer_deployment_readback_locator": w.rb_loc.to_dict(), "consumer_deployment_readback_digest": w.rb_loc.content_digest,
        "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "routing_target": w.routing_target,
        "flag_readback_probe": {"flag_key": w.flag_key, "observed_enabled": True, "routing_target": w.routing_target,
                                "probed_at_utc": _ms_iso(f_ms), "probe_clock_attestation_locator": f_clk.to_dict()},
        "fallback_health_probe": {"probe_target": "legacy_fallback", "healthy": True, "http_status": 200, "probe_latency_ms": 5,
                                  "probed_at_utc": _ms_iso(b_ms), "probe_clock_attestation_locator": b_clk.to_dict()},
        "recorded_at_utc": _ms_iso(_T_TOG_MS - 30_000), "clock_attestation_locator": pre_clk.to_dict(),
    }, "rollback_verifier")


def _put_inc_chain(
    w: SimpleNamespace, subj: dict[str, Any], disqs: tuple[ArtifactLocator, ...], pre_loc: ArtifactLocator,
    *, auth_role: str, nonce: str, drain_delta_ms: int, mode: str, extra_pred: bool,
    tog_center_off: int = 0, drn_center_off: int = 0, ack_delta_ms: int = 100, eff_off_ms: int | None = None,
) -> tuple[ArtifactLocator, ArtifactLocator, dict[str, ArtifactLocator]]:
    preds = [w.cut_proof, w.cut_loc, pre_loc, *disqs] + ([w.ff_loc] if extra_pred else [])
    base = {"migration_run_context_locator": w.run_loc.to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}
    auth_loc = stv._sign_put(w.store, w.keys, w.reg_loc, {"$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:inc-01", "subject": subj, "parameters_digest": _SHA_C, "predecessor_locators": [p.to_dict() for p in sort_artifact_locators(preds, field_name="p")], "approving_principal_ref": "principal:inc-01", "single_use_nonce": nonce, "issued_at_utc": _ms_iso(_T_TOG_MS - 20_000), "valid_until_utc": _ms_iso(_T_TOG_MS + 600_000)}, auth_role)
    evs = _put_events(w, auth_loc, pre_loc, drain_delta_ms=drain_delta_ms, mode=mode, tog_center_off=tog_center_off, drn_center_off=drn_center_off, ack_delta_ms=ack_delta_ms)
    eff_ms = _T_TOG_MS + (drain_delta_ms + 50 if eff_off_ms is None else eff_off_ms)
    res_ms = _T_TOG_MS + drain_delta_ms + 150 if eff_off_ms is None else max(_T_TOG_MS + drain_delta_ms + 150, eff_ms + 115)
    res_loc = stv._sign_put(w.store, w.keys, w.reg_loc, {"$schema": IncidentRollbackResult.SCHEMA, "incident_rollback_result_id": "inc-res-01", **{k: v for k, v in subj.items() if k != "subject_kind"}, "toggle_event_locator": evs["tog"].to_dict(), "feature_flag_ack_locator": evs["ack"].to_dict(), "rollback_drain_locator": evs["drn"].to_dict(), "feature_flag_readback_locator": evs["rbk"].to_dict(), "final_flag_enabled": False, "effective_legacy_path_transition_at_utc": _ms_iso(eff_ms), "completed_at_utc": _ms_iso(res_ms), "clock_attestation_locator": stv._make_clk(w.store, w.keys, w.reg_loc, "res", res_ms * 1000).to_dict()}, "rollback_executor")
    link = {"authorization_locator": auth_loc.to_dict(), "single_use_nonce": nonce, "subject": subj}
    resv = stv._sign_put(w.store, w.keys, w.reg_loc, {"$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "reservation_id": "resv:inc-01", "authorization_receipt_digest": auth_loc.content_digest, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": _ms_iso(_T_TOG_MS - 10_000)}, "reservation_service")
    exe = stv._sign_put(w.store, w.keys, w.reg_loc, {"$schema": ExecutionReceipt.SCHEMA, **base, **link, "execution_id": "exec:inc-01", "reservation_locator": resv.to_dict(), "execution_status": "succeeded", "action_result_locator": res_loc.to_dict(), "executed_at_utc": _ms_iso(res_ms + 50)}, "rollback_executor")
    cons = stv._sign_put(w.store, w.keys, w.reg_loc, {"$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:inc-01", "authorization_locator": auth_loc.to_dict(), "authorization_receipt_digest": auth_loc.content_digest, "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "single_use_nonce": nonce, "consumption_status": "consumed", "consumed_at_utc": _ms_iso(res_ms + 100)}, "consumption_ledger")
    return res_loc, stv._sign_put(w.store, w.keys, w.reg_loc, {"$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:inc-01", "authorization_locator": auth_loc.to_dict(), "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(), "action_result_locator": res_loc.to_dict(), "verified_at_utc": _ms_iso(res_ms + 150)}, "readiness_builder"), evs


def _put_disq(
    w: SimpleNamespace, *, cap_invalidation: bool, healthy_bucket: bool,
    fixture_cap: bool = False, alt_head: bool = False, cap_new_state: str = "invalidated", cap_ev_healthy: bool = False,
    snap_role: str = "registry_publisher", cap_scope_override: str | None = None, bad_ev_kind: str | None = None,
    col_result_ev: bool = False, alt_prior_snap: bool = False, early_new_snap: bool = False, mut_other_binding: bool = False,
    col_kw: Mapping[str, Any] | None = None,
) -> ArtifactLocator:
    if not cap_invalidation:
        return stv._make_bucket_wide_clk(w, 1, healthy=healthy_bucket, suffix="disq")
    sf = lambda d, r: stv._sign_put(w.store, w.keys, w.reg_loc, d, r)
    drv_id, drv_dig, cap_ref, cert_scope = cutover_driver_cap_scope(w.store, w.cut_core)
    base_prior = PrivateRegistrySnapshot.from_dict(w.store.get_json_artifact(w.reg_snap), require_signed=True)
    prior_loc = w.reg_snap if not alt_prior_snap else sf(replace(base_prior, snapshot_id="registry-snapshot:alt-prior", integrity=None).to_dict(), snap_role)
    prior_snap = PrivateRegistrySnapshot.from_dict(w.store.get_json_artifact(prior_loc), require_signed=True)
    if bad_ev_kind == "run_ctx":
        ev_loc = w.run_loc
    elif bad_ev_kind in ("cert_covering", "cert_other"):
        ev_loc = w.cert_loc if bad_ev_kind == "cert_covering" else sf({**stv._strip(w.store.get_json_artifact(w.cert_loc)), "certified_fingerprint_digest": _SHA_C}, "certification_transition_authority")
    elif col_result_ev:
        ev_loc = make_failing_collection_result(w.store, sf, w.cut_core, retrieved_at_utc=stv._iso_us((_T_TOG_MS - 70_000) * 1000), registry_snapshot_locator=prior_loc, **(col_kw or {}))
    else:
        ev_loc = stv._make_bucket_wide_clk(w, 1, healthy=cap_ev_healthy, suffix="capev")
    new_caps = tuple(replace(c, state=cap_new_state) if (c.capability_ref, c.resource_scope_ref) == (cap_ref, cert_scope) else c for c in prior_snap.capabilities)  # type: ignore[arg-type]
    new_scps = prior_snap.authorized_scopes
    if cap_scope_override is not None:
        drv = ArtifactLocator.from_digest("smart_ads/pipeboard_phase1_contract/v1", drv_dig)
        new_caps = (*prior_snap.capabilities, DriverCapabilityEntry(cap_ref, "1.0.0", drv_id, drv, drv_dig, cap_scope_override, cap_new_state, ("metric:spend",)))  # type: ignore[arg-type]
        new_scps = (*prior_snap.authorized_scopes, AuthorizedScopeRelation("front:pinna", "profile:pinna", "binding:meta-primary", cap_scope_override))
    new_bnds = (RegistryBinding("binding:other", "account:ibvi-01", "provider:pipeboard", "meta", "BRL", drv_id),) if mut_other_binding else prior_snap.bindings
    new_scps = (AuthorizedScopeRelation("front:pinna", "profile:pinna", "binding:other", cert_scope),) if mut_other_binding else new_scps
    new_iso = stv._iso_us((_T_TOG_MS - (75_000 if early_new_snap else 65_000)) * 1000, secs=True)
    new_loc = sf(replace(prior_snap, snapshot_id="registry-snapshot:ibvi-002", issued_at_utc=new_iso, bindings=new_bnds, authorized_scopes=new_scps, capabilities=new_caps, integrity=None).to_dict(), snap_role)
    w.cap_refs = (prior_loc, new_loc, ev_loc)
    head = None if fixture_cap else (stv._loc("smart_ads/live_certification_head/v1", "other-head") if alt_head else w.head_loc)
    inv = CapabilityInvalidationTransition(
        "transition:cap-01", cap_ref, prior_loc, prior_loc.content_digest,
        "fixture_certified" if fixture_cap else "live_certified", new_loc, new_loc.content_digest, "invalidated",
        "invalidate_fixture_certified" if fixture_cap else "invalidate_live_certified", (ev_loc,), head, "latency_breach",
        "principal:cap-auth", stv._iso_us((_T_TOG_MS - 60_000) * 1000, secs=True), 1,
    )
    return sf(inv.to_dict(), "capability_registry_authority")


def _put_receipt(
    w: SimpleNamespace, disqs: tuple[ArtifactLocator, ...], pre_loc: ArtifactLocator,
    evs: dict[str, ArtifactLocator], res_loc: ArtifactLocator, proof_loc: ArtifactLocator,
    *, drain_delta_ms: int, duplicate_log: bool, b_comp_off_ms: int = 150, g_comp_off_ms: int = 50,
    final_legacy_route: str | None = None,
) -> ArtifactLocator:
    qlog = _put_query_log(w, evs["tog"], duplicate=duplicate_log, b_comp_off_ms=b_comp_off_ms, g_comp_off_ms=g_comp_off_ms)
    final_rb = _put_readback(w, "final", _T_TOG_MS + drain_delta_ms + 500, disabled_route=final_legacy_route or w.disabled_legacy_route)
    rcpt_clk = stv._make_clk(w.store, w.keys, w.reg_loc, "rcpt", (_T_TOG_MS + 900) * 1000)
    return stv._sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": IncidentRollbackReceipt.SCHEMA, "incident_rollback_receipt_id": "inc-rcpt-01",
        "migration_run_context_locator": w.run_loc.to_dict(), "cutover_effect_proof_locator": w.cut_proof.to_dict(),
        "cutover_execution_result_locator": w.cut_loc.to_dict(), "cutover_execution_result_digest": w.cut_loc.content_digest,
        "tripartite_cutover_digest": w.tri_digest, "effective_cutover_at_utc": w.cut_ts,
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


def _maybe_rewire_cut_rb(
    w: SimpleNamespace, keys: dict[str, rbt._Key], sign_fn: Any, cut_rb_commit: str | None, cut_rb_stale_own: bool, dep_release_id: str | None,
) -> None:
    if dep_release_id is not None:
        w.rb_s = replace(w.rb_s, deployed_release_id=dep_release_id, capture_replay_digest="", integrity=None)
    if dep_release_id is not None or cut_rb_commit is not None or cut_rb_stale_own:
        rb_clk, cap_iso = None, None
        if cut_rb_stale_own:
            pre_up = w.cut_ts_us + 10_000
            clk_doc = ClockAttestation("clock:rbk-own", stv._iso_us(pre_up), 900, stv._iso_us(pre_up - 299_133_456, secs=True), stv._iso_us(pre_up + 60_866_544, secs=True), 600).to_dict()
            rb_clk, cap_iso = stv._sign_put(w.store, keys, w.reg_loc, clk_doc, "clock"), stv._iso_us(pre_up)
        w.rb_loc = _put_readback(w, "cut", w.cut_ts_us // 1000 - 5_000, commit_sha=cut_rb_commit, clk_loc=rb_clk, captured_iso=cap_iso)
        w.cut_core.update(consumer_deployment_readback_locator=w.rb_loc.to_dict(), consumer_deployment_readback_digest=w.rb_loc.content_digest)
        w.cut_loc = sign_fn(w.cut_core, "cutover_executor")
        w.cut_proof = rewire_cut_effect(w.store, sign_fn, w)


def _build_incident(
    base: SimpleNamespace, keys: dict[str, rbt._Key], *, healthy_bucket: bool = False, cap_invalidation: bool = False, fixture_cap: bool = False, alt_head: bool = False,
    auth_role: str = "incident_rollback_authorizer", nonce: str = "nonce-inc-0001", drain_delta_ms: int = 200, mode: str = "incident_rollback",
    duplicate_log: bool = False, extra_pred: bool = False, cut_digest: str | None = None, cut_ts: str | None = None, flag_probe_ms: int | None = None, fb_probe_ms: int | None = None,
    tog_center_off: int = 0, drn_center_off: int = 0, ack_delta_ms: int = 100, b_comp_off_ms: int = 150, g_comp_off_ms: int = 50, final_legacy_route: str | None = None,
    cut_rb_commit: str | None = None, cut_rb_stale_own: bool = False, dep_release_id: str | None = None, cap_new_state: str = "invalidated", cap_ev_healthy: bool = False,
    eff_off_ms: int | None = None, snap_role: str = "registry_publisher", cap_scope_override: str | None = None, bad_ev_kind: str | None = None, col_result_ev: bool = False,
    alt_prior_snap: bool = False, early_new_snap: bool = False, mut_other_binding: bool = False, col_kw: Mapping[str, Any] | None = None,
) -> SimpleNamespace:
    w = stv._clone_world(base)
    sign_fn = lambda d, r: stv._sign_put(w.store, keys, w.reg_loc, d, r)
    _maybe_rewire_cut_rb(w, keys, sign_fn, cut_rb_commit, cut_rb_stale_own, dep_release_id)
    disq_loc = _put_disq(w, cap_invalidation=cap_invalidation, healthy_bucket=healthy_bucket, fixture_cap=fixture_cap, alt_head=alt_head, cap_new_state=cap_new_state, cap_ev_healthy=cap_ev_healthy, snap_role=snap_role, cap_scope_override=cap_scope_override, bad_ev_kind=bad_ev_kind, col_result_ev=col_result_ev, alt_prior_snap=alt_prior_snap, early_new_snap=early_new_snap, mut_other_binding=mut_other_binding, col_kw=col_kw)
    disqs = sort_artifact_locators((disq_loc,), field_name="disq")
    pre_loc = _put_prestate(w, mode, flag_probe_ms=flag_probe_ms, fb_probe_ms=fb_probe_ms)
    subj = IncidentRollbackTarget("incident_rollback_target", w.run_loc, w.cut_proof, w.cut_loc, w.cut_loc.content_digest, w.tri_digest if cut_digest is None else cut_digest, cut_ts or w.cut_ts, disqs, pre_loc, CONSUMER_REPOSITORY, w.c_sha, w.rb_loc, w.rb_loc.content_digest, w.ff_loc, w.dg_loc, w.flag_key, w.routing_target, True).to_dict()
    res_loc, proof_loc, evs = _put_inc_chain(w, subj, disqs, pre_loc, auth_role=auth_role, nonce=nonce, drain_delta_ms=drain_delta_ms, mode=mode, extra_pred=extra_pred, tog_center_off=tog_center_off, drn_center_off=drn_center_off, ack_delta_ms=ack_delta_ms, eff_off_ms=eff_off_ms)
    rcpt_loc = _put_receipt(w, disqs, pre_loc, evs, res_loc, proof_loc, drain_delta_ms=drain_delta_ms, duplicate_log=duplicate_log, b_comp_off_ms=b_comp_off_ms, g_comp_off_ms=g_comp_off_ms, final_legacy_route=final_legacy_route)
    roles = {role: keys[role].key_id for role in S16_INCIDENT_ROLLBACK_ROLE_KEYS}
    return SimpleNamespace(w=w, res_loc=res_loc, proof_loc=proof_loc, rcpt_loc=rcpt_loc, roles=roles, keys=keys, pins=s16_pins(keys, stab=False))


def test_module_hygiene_and_exports() -> None:
    src = Path(irv.__file__)
    _expect(not scan_pure_layer_ast_violations(src.read_text(encoding="utf-8"), filename=str(src)), "application purity")
    expect_line_budgets(src, Path(__file__))
    expect_no_asserts(src, Path(__file__))
    for sym in ("verify_incident_rollback_result", "verify_incident_rollback_receipt", "S16_INCIDENT_ROLLBACK_ROLE_KEYS"):
        _expect(sym in app_pkg.__all__ and hasattr(app_pkg, sym), f"{sym} exported")


def test_incident_rollback_result_and_receipt_pass(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace) -> None:
    inc = _build_incident(s15_base, s16_keys)
    ids = ("b-000", "g-000", "g-001", "l-000")
    r1 = verify_incident_rollback_result(
        store=inc.w.store, effect_proof_locator=inc.proof_loc, incident_rollback_result_locator=inc.res_loc,
        signature_verifier=inc.w.verifier, **inc.pins,
    )
    r2 = verify_incident_rollback_receipt(
        store=inc.w.store, receipt_locator=inc.rcpt_loc, observed_injected_query_ids=ids,
        signature_verifier=inc.w.verifier, **inc.pins,
    )
    _expect(r1.role_keys_pinned and r2.final_legacy_readback.live_default_enabled is False, "result & receipt PASS")
    stv._raises("injected vs completed", lambda: verify_incident_rollback_receipt(
        store=inc.w.store, receipt_locator=inc.rcpt_loc, observed_injected_query_ids=(*ids, "l-missing"),
        signature_verifier=inc.w.verifier, **inc.pins,
    ))


_INC_NEG_CASES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("retire live_certified", {"cap_invalidation": True, "fixture_cap": True}),
    ("disqualifying_evidence[0].head", {"cap_invalidation": True, "alt_head": True}),
    ("healthy non-drifting bucket", {"healthy_bucket": True}),
    ("authorization", {"auth_role": "cutover_authorizer"}),
    ("rollback_mode", {"mode": "rollback_test"}),
    ("500 ms", {"drain_delta_ms": 490}),
    ("duplicate query_id", {"duplicate_log": True}),
    ("unexpected predecessor", {"extra_pred": True}),
    ("tripartite_cutover_digest", {"cut_digest": "sha256:" + "d" * 64}),
    ("effective_cutover_at_utc", {"cut_ts": "2026-12-01T12:01:39.000000Z"}),
    ("flag_readback_probe.probed_at_utc", {"flag_probe_ms": stv._T_CUT_US // 1000 - 1_000}),
    ("fallback_health_probe.probed_at_utc", {"fb_probe_ms": _T_TOG_MS - 2 * 3_600_000}),
    ("500 ms", {"drain_delta_ms": 470, "tog_center_off": -10, "drn_center_off": 10}),
    ("chronology violated", {"ack_delta_ms": 185}),
    ("drain_clock lower bound", {"b_comp_off_ms": 195}),
)


def test_incident_rollback_capability_invalidation_and_negatives(
    s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace,
) -> None:
    clk_key, cap_kid, ids = s16_keys["clock"].key_id, s16_keys["capability_registry_authority"].key_id, ("b-000", "g-000", "g-001", "l-000")
    cap_inc = _build_incident(s15_base, s16_keys, cap_invalidation=True)
    ok_cap = verify_incident_rollback_receipt(
        store=cap_inc.w.store, receipt_locator=cap_inc.rcpt_loc, observed_injected_query_ids=ids,
        signature_verifier=cap_inc.w.verifier, expected_capability_registry_key_id=cap_kid, **cap_inc.pins,
    )
    _expect(ok_cap.role_keys_pinned, "capability invalidation incident rollback PASS")
    stv._raises("expected_capability_registry_key_id", lambda: verify_incident_rollback_result(
        store=cap_inc.w.store, effect_proof_locator=cap_inc.proof_loc, incident_rollback_result_locator=cap_inc.res_loc,
        signature_verifier=cap_inc.w.verifier, **cap_inc.pins,
    ))
    for bad_key in (clk_key, cap_inc.roles["rollback_verifier"]):
        stv._raises("must be distinct", lambda bk=bad_key: verify_incident_rollback_result(
            store=cap_inc.w.store, effect_proof_locator=cap_inc.proof_loc, incident_rollback_result_locator=cap_inc.res_loc,
            signature_verifier=cap_inc.w.verifier, expected_capability_registry_key_id=bk, **cap_inc.pins,
        ))
    for label, kw in _INC_NEG_CASES:
        bad = _build_incident(s15_base, s16_keys, **kw)
        cap_id = cap_kid if kw.get("cap_invalidation") else None
        if label in ("duplicate query_id", "drain_clock lower bound"):
            fn = lambda: verify_incident_rollback_receipt(
                store=bad.w.store, receipt_locator=bad.rcpt_loc, observed_injected_query_ids=ids,
                signature_verifier=bad.w.verifier, **bad.pins,
            )
        else:
            fn = lambda: verify_incident_rollback_result(
                store=bad.w.store, effect_proof_locator=bad.proof_loc, incident_rollback_result_locator=bad.res_loc,
                signature_verifier=bad.w.verifier, expected_capability_registry_key_id=cap_id, **bad.pins,
            )
        stv._raises(label, fn)


def test_incident_rollback_ambiguous_inflight_and_disabled_route_negatives(
    s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace,
) -> None:
    ids = ("b-000", "g-000", "g-001", "l-000")
    for label, kw in (
        ("ambiguous completion in [tog - m_tog, tog + m_tog]", {"g_comp_off_ms": 0}),
        ("ambiguous completion in [tog - m_tog, tog + m_tog]", {"g_comp_off_ms": 30}),
        ("live_disabled_legacy_route", {"final_legacy_route": "/other"}),
        ("cutover_readback.consumer_commit_sha", {"cut_rb_commit": "b" * 40}),
        ("cutover_readback: capture age exceeds max_capture_age_seconds", {"cut_rb_stale_own": True}),
        ("deployed_release_id", {"dep_release_id": "rel-s16-slot8"}),
    ):
        bad = _build_incident(s15_base, s16_keys, **kw)
        stv._raises(label, lambda b=bad: verify_incident_rollback_receipt(
            store=b.w.store, receipt_locator=b.rcpt_loc, observed_injected_query_ids=ids,
            signature_verifier=b.w.verifier, **b.pins,
        ))
    w_late = stv._clone_world(s15_base)
    rewire_dep_slot(w_late.store, lambda d, r: stv._sign_put(w_late.store, s16_keys, w_late.reg_loc, d, r),
                    w_late, {"verified_at_utc": "2026-11-01T00:05:10Z"})
    man = MigrationManifest.from_dict(w_late.store.get_json_artifact(w_late.man_loc), require_signed=True)
    ctx = irv.make_s16_check_context(
        store=w_late.store, signature_verifier=w_late.verifier, require_signed=True, allow_unpinned=False,
        required_roles=S16_INCIDENT_ROLLBACK_ROLE_KEYS, **s16_pins(s16_keys, stab=False),
    )
    stv._raises("verified_at_utc", lambda: verify_manifest_deployment_config_slot(
        ctx, man, expected_repo=CONSUMER_REPOSITORY, expected_commit_sha=w_late.c_sha, label="s16",
    ))
    cut_rb_loc = ArtifactLocator.from_dict(s15_base.cut_core["consumer_deployment_readback_locator"])
    dg = IbviAdsDelegationContract.from_dict(_clone_store_json(s15_base, s15_base.dg_loc), require_signed=True)
    for pop_ref in (f"cell-object:{s15_base.adp_ref.file_content_sha256}", _clone_store_json(s15_base, cut_rb_loc)["clock_attestation_locator"]["object_ref"], s15_base.rb_s.capture_tool_identity.git_artifact_provenance_locator.object_ref, dg.host_conductor_git_provenance_locator.object_ref):
        miss = _build_incident(s15_base, s16_keys); miss.w.store._blobs.pop(pop_ref)
        stv._raises("missing", lambda m=miss: verify_incident_rollback_receipt(store=m.w.store, receipt_locator=m.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=m.w.verifier, **m.pins))
    clk2 = rbt._Key(*__import__("tests.governance._pr45_fixtures", fromlist=["make_ed25519_keypair"]).make_ed25519_keypair(s16_keys["clock"].pem.parent, "inc_clk2"))
    w_r2 = _build_incident(s15_base, s16_keys)
    r2_clk = stv._sign_put(w_r2.w.store, {**s16_keys, "clock": clk2}, w_r2.w.reg_loc, ClockAttestation("clock:r24", stv._iso_us((_T_TOG_MS + 900) * 1000), 10, stv._iso_us((_T_TOG_MS - 60_000) * 1000, secs=True), stv._iso_us((_T_TOG_MS + 120_000) * 1000, secs=True), 600).to_dict(), "clock")
    rcpt2 = stv._sign_put(w_r2.w.store, s16_keys, w_r2.w.reg_loc, {**stv._strip(w_r2.w.store.get_json_artifact(w_r2.rcpt_loc)), "clock_attestation_locator": r2_clk.to_dict()}, "rollback_verifier")
    v_h_w = SimpleNamespace(verify_p1_envelope_signature=lambda *, envelope, domain_prefix, store: (stv.gov_p1.verify_envelope(dict(envelope), domain_prefix, clk2.raw32) if envelope["integrity"]["key_id"] == clk2.key_id else w_r2.w.verifier.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)), is_authenticated_historical_role_key=lambda integ, role: role == "clock" and integ is not None and integ.key_id == s16_keys["clock"].key_id)
    out_c2 = ClockAttestation.from_dict(w_r2.w.store.get_json_artifact(r2_clk))
    stv._raises("expected_clock_key_id", lambda: verify_incident_rollback_result(store=w_r2.w.store, effect_proof_locator=w_r2.proof_loc, incident_rollback_result_locator=w_r2.res_loc, clock=out_c2, signature_verifier=v_h_w, **{**w_r2.pins, "expected_clock_key_id": clk2.key_id}))  # type: ignore[arg-type]
    _expect(verify_incident_rollback_receipt(store=w_r2.w.store, receipt_locator=rcpt2, observed_injected_query_ids=ids, clock=out_c2, signature_verifier=v_h_w, **{**w_r2.pins, "expected_clock_key_id": clk2.key_id}).role_keys_pinned, "receipt allows historical result clock")


def _clone_store_json(base: SimpleNamespace, loc: ArtifactLocator) -> dict[str, Any]:
    w = stv._clone_world(base)
    return w.store.get_json_artifact(loc)


def test_incident_rollback_cutover_readback_and_cond_missing(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace) -> None:
    cap_kid, ids = s16_keys["capability_registry_authority"].key_id, ("b-000", "g-000", "g-001", "l-000")
    miss_res = _build_incident(s15_base, s16_keys)
    miss_res.w.store._blobs.pop(s15_base.rb_loc.object_ref)
    stv._raises("missing", lambda: verify_incident_rollback_result(store=miss_res.w.store, effect_proof_locator=miss_res.proof_loc, incident_rollback_result_locator=miss_res.res_loc, signature_verifier=miss_res.w.verifier, **miss_res.pins))
    for pop_ref in (s15_base.cond_ref, s15_base.rb_loc.object_ref, s15_base.ff_loc.object_ref, s15_base.dg_loc.object_ref, s15_base.dep_loc.object_ref):
        miss = _build_incident(s15_base, s16_keys)
        miss.w.store._blobs.pop(pop_ref)
        stv._raises("missing", lambda m=miss: verify_incident_rollback_receipt(store=m.w.store, receipt_locator=m.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=m.w.verifier, **m.pins))
    for idx in range(3):
        cap_m = _build_incident(s15_base, s16_keys, cap_invalidation=True)
        cap_m.w.store._blobs.pop(cap_m.w.cap_refs[idx].object_ref)
        stv._raises("missing", lambda m=cap_m: verify_incident_rollback_result(store=m.w.store, effect_proof_locator=m.proof_loc, incident_rollback_result_locator=m.res_loc, signature_verifier=m.w.verifier, expected_capability_registry_key_id=cap_kid, **m.pins))
    for bad_kw, frag in (
        ({"cap_invalidation": True, "cap_new_state": "live_certified"}, "invalid target capability CAS mutation"),
        ({"cap_invalidation": True, "cap_ev_healthy": True}, "bucket is healthy or outside"),
        ({"cap_invalidation": True, "snap_role": "capability_registry_authority"}, "registry_publisher"),
        ({"cap_invalidation": True, "cap_scope_override": "scope:other-scope"}, "snapshot.authorized_scopes"),
        ({"cap_invalidation": True, "bad_ev_kind": "run_ctx"}, "unsupported disqualifying evidence schema"),
        ({"cap_invalidation": True, "alt_prior_snap": True}, "prior_snapshot_locator"),
        ({"cap_invalidation": True, "early_new_snap": True, "col_result_ev": True}, "snapshot or evidence chronology violated"),
        ({"cap_invalidation": True, "mut_other_binding": True}, "snapshot.bindings"),
        ({"cap_invalidation": True, "col_result_ev": True, "col_kw": {"call_side": "reference"}}, "operational_read/operational"),
        ({"cap_invalidation": True, "col_result_ev": True, "col_kw": {"collection_purpose": "fixture_7a"}}, "operational_read/operational"),
        ({"cap_invalidation": True, "col_result_ev": True, "col_kw": {"driver_id": "other_driver"}}, "driver_id"),
    ):
        bad_c = _build_incident(s15_base, s16_keys, **bad_kw)
        stv._raises(frag, lambda b=bad_c: verify_incident_rollback_result(store=b.w.store, effect_proof_locator=b.proof_loc, incident_rollback_result_locator=b.res_loc, signature_verifier=b.w.verifier, expected_capability_registry_key_id=cap_kid, **b.pins))
    ok_col = _build_incident(s15_base, s16_keys, cap_invalidation=True, col_result_ev=True)
    _expect(verify_incident_rollback_result(store=ok_col.w.store, effect_proof_locator=ok_col.proof_loc, incident_rollback_result_locator=ok_col.res_loc, signature_verifier=ok_col.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_col.pins).role_keys_pinned, "failing CollectionResult accepted as capability invalidation evidence")
    late_eff = _build_incident(s15_base, s16_keys, drain_delta_ms=480, eff_off_ms=515)
    stv._raises("exceeds 500 ms transition bound", lambda: verify_incident_rollback_result(store=late_eff.w.store, effect_proof_locator=late_eff.proof_loc, incident_rollback_result_locator=late_eff.res_loc, signature_verifier=late_eff.w.verifier, **late_eff.pins))
def _promo_base(fs: FilesystemCellObjectStore, s: Mapping[str, Any], keys: dict[str, rbt._Key], verifier: Any, promo_reg: ArtifactLocator) -> SimpleNamespace:
    mem = InMemoryCellObjectStore()
    mem._blobs.update({ref: fs.get_bytes(ref) for ref in fs.iter_object_refs()})
    kmap = (("run", "run_loc"), ("manifest", "man_loc"), ("mvr", "mvr_loc"), ("payload", "pay_loc"), ("att", "att_loc"), ("att_proof", "rep_loc"), ("g4", "g4_loc"), ("g4_profile", "prof_loc"), ("cut", "cut_loc"), ("head", "head_loc"), ("transition", "trn_loc"), ("certificate", "cert_loc"), ("release", "seam_loc"), ("dep_res", "dep_loc"), ("ff", "ff_loc"), ("del", "dg_loc"), ("cut_rb_loc", "rb_loc"))
    return SimpleNamespace(base_blobs=mem._blobs, keys=keys, anchor_key=keys["trust_anchor"], verifier=verifier, reg_loc=promo_reg, **{b: s[a] for a, b in kmap}, **{k: s[k] for k in ("cut_proof", "cut_core", "ff_s", "rb_s", "tri_digest", "cut_ts", "cut_ts_us", "c_sha", "flag_key", "routing_target", "disabled_legacy_route", "cert_until", "g4_until", "adp_ref", "flg_ref", "cond_ref", "reg_snap")})

def test_r13_initial_promotion_op_renewal_and_7b_algo_pin(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace, tmp_path: Path) -> None:
    fs = FilesystemCellObjectStore(tmp_path / "promo_store"); promo_reg = stv._build_signed_registry(fs, s16_keys)
    promo_base = _promo_base(fs, seed_s15_cutover_world(tmp_path / "seed", fs, s16_keys, promo_reg, promote_live_snap=True), s16_keys, s15_base.verifier, promo_reg)
    cap_kid, ids = s16_keys["capability_registry_authority"].key_id, ("b-000", "g-000", "g-001", "l-000")
    ok_promo = _build_incident(promo_base, s16_keys, cap_invalidation=True, col_result_ev=True)
    _expect(verify_incident_rollback_receipt(store=ok_promo.w.store, receipt_locator=ok_promo.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_promo.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_promo.pins).role_keys_pinned, "promoted snapshot passes")
    bad_p = _build_incident(promo_base, s16_keys, cap_invalidation=True, col_result_ev=True, alt_prior_snap=True)
    stv._raises("prior_snapshot_locator", lambda: verify_incident_rollback_result(store=bad_p.w.store, effect_proof_locator=bad_p.proof_loc, incident_rollback_result_locator=bad_p.res_loc, signature_verifier=bad_p.w.verifier, expected_capability_registry_key_id=cap_kid, **bad_p.pins))
    cert_sel = ArtifactLocator.from_dict(_clone_store_json(s15_base, s15_base.trn_loc)["gate3_selection_locator"])
    for ckw, frag in (({"gate3_renewal_override": cert_sel}, "expired_gate3_selection"), ({"collection_purpose": "live_verification_7b", "call_side": "candidate"}, "operational_read/operational"), ({"cert_override": stv._loc("smart_ads/live_certification_certificate/v1", "wrong")}, "prereq.certificate")):
        bad_c = _build_incident(s15_base, s16_keys, cap_invalidation=True, col_result_ev=True, col_kw=ckw)
        stv._raises(frag, lambda b=bad_c: verify_incident_rollback_result(store=b.w.store, effect_proof_locator=b.proof_loc, incident_rollback_result_locator=b.res_loc, signature_verifier=b.w.verifier, expected_capability_registry_key_id=cap_kid, **b.pins))
    stv._raises("cert_7b_algorithm_digests: required", lambda: verify_incident_rollback_result(store=ok_promo.w.store, effect_proof_locator=ok_promo.proof_loc, incident_rollback_result_locator=ok_promo.res_loc, signature_verifier=ok_promo.w.verifier, expected_capability_registry_key_id=cap_kid, **{**ok_promo.pins, "cert_7b_algorithm_digests": None}))
    ra_mod = __import__("smart_ads.adapters.consumer.routing_analyzer", fromlist=["Cpython312AstConsumerRoutingAnalyzer", "sys"])
    analysis = ra_mod.Cpython312AstConsumerRoutingAnalyzer().analyze_consumer_routing(adapter_bytes=ok_promo.w.store.get_bytes(ok_promo.w.rb_s.live_adapter_object_ref), feature_flag_bytes=ok_promo.w.store.get_bytes(ok_promo.w.rb_s.live_feature_flag_object_ref), contract=ok_promo.w.ff_s)
    stub = type("_StubRA", (), {"analyze_consumer_routing": lambda self, **kw: analysis})()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(ra_mod.sys, "version_info", (3, 13, 0, "final", 0))
        stv._raises("CPython 3.12", lambda: verify_incident_rollback_result(store=ok_promo.w.store, effect_proof_locator=ok_promo.proof_loc, incident_rollback_result_locator=ok_promo.res_loc, signature_verifier=ok_promo.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_promo.pins))
        stv._raises("CPython 3.12", lambda: verify_incident_rollback_receipt(store=ok_promo.w.store, receipt_locator=ok_promo.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_promo.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_promo.pins))
        _expect(verify_incident_rollback_result(store=ok_promo.w.store, effect_proof_locator=ok_promo.proof_loc, incident_rollback_result_locator=ok_promo.res_loc, signature_verifier=ok_promo.w.verifier, routing_analyzer=stub, expected_capability_registry_key_id=cap_kid, **ok_promo.pins).role_keys_pinned and verify_incident_rollback_receipt(store=ok_promo.w.store, receipt_locator=ok_promo.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_promo.w.verifier, routing_analyzer=stub, expected_capability_registry_key_id=cap_kid, **ok_promo.pins).role_keys_pinned, "3.13 inc")
    for fn_call in (lambda: verify_incident_rollback_result(store=ok_promo.w.store, effect_proof_locator=ok_promo.proof_loc, incident_rollback_result_locator=ok_promo.res_loc, signature_verifier=ok_promo.w.verifier, routing_analyzer="bad", expected_capability_registry_key_id=cap_kid, **ok_promo.pins), lambda: verify_incident_rollback_receipt(store=ok_promo.w.store, receipt_locator=ok_promo.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_promo.w.verifier, routing_analyzer="bad", expected_capability_registry_key_id=cap_kid, **ok_promo.pins)): stv._raises("ConsumerRoutingAnalyzerPort", fn_call)  # type: ignore[arg-type]
    r_rc, _ = __import__("smart_ads.application.retention_service", fromlist=["build_retention_root"]).build_retention_root(root_id="root:r20-rcpt", cell_ref="cell:ibvi-primary", migration_run_context_locator=ok_promo.w.run_loc, target_artifact_locator=ok_promo.rcpt_loc, created_at_utc="2026-12-16T00:00:00Z", store=ok_promo.w.store, parquet_codec=StdlibParquetLandingCodec())
    pin_i = InMemoryCellObjectStore(); pin_i._blobs.update({ref: ok_promo.w.store.get_bytes(ref) for ref in r_rc.pinned_object_refs})
    _expect(verify_incident_rollback_result(store=pin_i, effect_proof_locator=ok_promo.proof_loc, incident_rollback_result_locator=ok_promo.res_loc, signature_verifier=ok_promo.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_promo.pins).role_keys_pinned and verify_incident_rollback_receipt(store=pin_i, receipt_locator=ok_promo.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_promo.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_promo.pins).role_keys_pinned, "pinned-only inc replay")
    _expect(verify_incident_rollback_result(store=ok_promo.w.store, effect_proof_locator=ok_promo.proof_loc, incident_rollback_result_locator=ok_promo.res_loc, signature_verifier=ok_promo.w.verifier, allow_unpinned=True, expected_capability_registry_key_id=None, **ok_promo.pins).role_keys_pinned is False and verify_incident_rollback_receipt(store=ok_promo.w.store, receipt_locator=ok_promo.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_promo.w.verifier, allow_unpinned=True, expected_capability_registry_key_id=None, **ok_promo.pins).role_keys_pinned is False, "unpinned cap key")
def test_r15_promotion_cap_digest_and_renewal_window_regressions(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace, tmp_path: Path) -> None:
    cap_kid, ids = s16_keys["capability_registry_authority"].key_id, ("b-000", "g-000", "g-001", "l-000")
    fs0 = FilesystemCellObjectStore(tmp_path / "unpromo_store"); r0 = stv._build_signed_registry(fs0, s16_keys)
    unp = _promo_base(fs0, seed_s15_cutover_world(tmp_path / "seed0", fs0, s16_keys, r0, promote_live_snap=False), s16_keys, s15_base.verifier, r0)
    b_unp = _build_incident(unp, s16_keys, cap_invalidation=True, col_result_ev=True)
    stv._raises("expected 'fixture_certified', got 'live_certified'", lambda: verify_incident_rollback_result(store=b_unp.w.store, effect_proof_locator=b_unp.proof_loc, incident_rollback_result_locator=b_unp.res_loc, signature_verifier=b_unp.w.verifier, expected_capability_registry_key_id=cap_kid, **b_unp.pins))
    rsnap = PrivateRegistrySnapshot.from_dict(_clone_store_json(s15_base, s15_base.reg_snap), require_signed=True)
    drv_id, _, cap_ref, scp = cutover_driver_cap_scope(stv._clone_world(s15_base).store, s15_base.cut_core)
    single_dig = rsnap.get_capability(cap_ref, scp).capability_snapshot_digest
    b_sd = _build_incident(s15_base, s16_keys, cap_invalidation=True, col_result_ev=True, col_kw={"cap_dig_override": single_dig})
    stv._raises("driver_capability_snapshot_digest", lambda: verify_incident_rollback_result(store=b_sd.w.store, effect_proof_locator=b_sd.proof_loc, incident_rollback_result_locator=b_sd.res_loc, signature_verifier=b_sd.w.verifier, expected_capability_registry_key_id=cap_kid, **b_sd.pins))
    ok_adm = _build_incident(s15_base, s16_keys, cap_invalidation=True, col_result_ev=True)
    cr_d = ok_adm.w.store.get_json_artifact(ok_adm.w.cap_refs[2])
    orig_adm = AdmittedCollection.from_dict(ok_adm.w.store.get_json_artifact(ArtifactLocator.from_dict(cr_d["admitted_collection_locator"])), require_signed=True)
    ctx_a = stv.sv.make_s16_check_context(store=ok_adm.w.store, signature_verifier=ok_adm.w.verifier, require_signed=True, allow_unpinned=False, required_roles=S16_INCIDENT_ROLLBACK_ROLE_KEYS, **ok_adm.pins)
    adm_clk = stv.sv.authenticate_bound_clock(ctx_a, orig_adm.clock_attestation_locator, orig_adm.admitted_at_utc, label="r15")
    rav = __import__("smart_ads.application.readiness_attestation_verification", fromlist=["_verify_snapshot_promotion_cas"])
    trn_d = ok_adm.w.store.get_json_artifact(ArtifactLocator.from_dict(ok_adm.w.store.get_json_artifact(ok_adm.w.head_loc)["transition_locator"]))
    c7b = rav.Certification7BRecord.from_dict(ok_adm.w.store.get_json_artifact(ArtifactLocator.from_dict(trn_d["certification_7b_locator"])), require_signed=True)
    adm7b = AdmittedCollection.from_dict(ok_adm.w.store.get_json_artifact(c7b.candidate_execution.admitted_collection_locator), require_signed=True)
    s7b = PrivateRegistrySnapshot.from_dict(ok_adm.w.store.get_json_artifact(adm7b.registry_snapshot_locator), require_signed=True)
    for mod, frag in (({"capabilities": tuple(replace(c, required_metrics=("metric:tamper",)) for c in rsnap.capabilities)}, "invalid capability transition"), ({"issued_at_utc": "2026-11-28T23:59:59Z"}, "must succeed 7B transition")):
        stv._raises(frag, lambda m=mod: rav._verify_snapshot_promotion_cas(s7b, replace(rsnap, integrity=None, **m), {(cap_ref, scp)}, (c7b.candidate_execution.retrieved_at_utc, c7b.reference_execution.retrieved_at_utc, trn_d["finalized_at_utc"]), label="r15"))
    stv._raises("must succeed 7B transition", lambda: rav._verify_snapshot_promotion_cas(s7b, rsnap, {(cap_ref, scp)}, (c7b.candidate_execution.retrieved_at_utc, "2026-12-01T00:00:00Z", trn_d["finalized_at_utc"]), label="r16"))
    cut_a, c_ret = ctx_a.model(ok_adm.w.cut_loc, stv.CutoverExecutionResult, label="r15.cut"), c7b.candidate_execution.retrieved_at_utc
    r_lat = (datetime.datetime.fromisoformat(c_ret.replace("Z", "+00:00")) + datetime.timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ctx_ref = SimpleNamespace(**{k: getattr(ctx_a, k) for k in ("store", "verifier", "require_signed", "allow_unpinned", "require_dict_signer", "require_signer")}, load_dict=lambda loc, sch, ks=None, *, label: {**ctx_a.load_dict(loc, sch, ks, label=label), "finalized_at_utc": c_ret} if sch == "smart_ads/live_certification_transition/v1" else ctx_a.load_dict(loc, sch, ks, label=label), model=lambda loc, cls, *, label: replace(o := ctx_a.model(loc, cls, label=label), reference_execution=replace(o.reference_execution, retrieved_at_utc=r_lat), integrity=None) if cls is rav.Certification7BRecord else ctx_a.model(loc, cls, label=label))
    stv._raises("precedes 7B candidate/reference retrieval", lambda: rav.resolve_cutover_certified_driver(ctx_ref, cut_a, label="r16"))
    stv._raises("precedes 7B candidate/reference retrieval", lambda: stv.sv.verify_live_certification_head_chain(ctx_ref, ok_adm.w.head_loc, expected_run=ok_adm.w.run_loc, expected_transition_loc=ArtifactLocator.from_dict(ok_adm.w.store.get_json_artifact(ok_adm.w.head_loc)["transition_locator"]), expected_certificate_loc=ArtifactLocator.from_dict(ok_adm.w.store.get_json_artifact(ok_adm.w.head_loc)["certificate_locator"]), expected_selection_loc=ArtifactLocator.from_dict(trn_d["gate3_selection_locator"]), expected_7b_loc=ArtifactLocator.from_dict(trn_d["certification_7b_locator"])))
    cr_raw = {k: v for k, v in cr_d.items() if k != "integrity"}
    for ovr, frag in (({"call_side": "candidate"}, "operational_read/operational"), ({"requested_capabilities": [cap_ref, "cap:other"]}, "requested_capabilities")):
        bad_cr = stv._sign_put(ok_adm.w.store, s16_keys, ok_adm.w.reg_loc, {**cr_raw, **ovr}, "upstream")
        stv._raises(frag, lambda l=bad_cr: rav.verify_disqualifying_collection_result(ctx_a, l, cut_a, c7b, adm7b, ArtifactLocator.from_dict(cr_d["registry_snapshot_locator"]), rsnap, cap_ref, cutover_upper_us=0, inv_ts_us=9 * 10**15, label="r16"))
    for mod, frag in (({"valid_until_utc": "2026-12-01T14:00:00Z"}, "certificate or registry snapshot expired"), ({"resource_ref_mapping_version": "v2-tamper", "resource_mapping_contract_digest": ""}, "resource_mapping")):
        stv._raises(frag, lambda m=mod: rav._check_op_read_prereqs(ctx_a, cut_a, adm7b, orig_adm, c7b.candidate_execution, adm_clk, replace(rsnap, integrity=None, **m), label="r15"))
    _expect(jcs_sha256([rsnap.get_capability(c, orig_adm.resource_scope_ref).to_dict() for c in orig_adm.requested_capabilities]) == orig_adm.driver_capability_snapshot_digest != single_dig, "admit_collection matches array digest")
    b_dl = _build_incident(s15_base, s16_keys, cap_invalidation=True, col_result_ev=True, col_kw={"renewal_until_override": stv._iso_us((_T_TOG_MS - 40_000) * 1000, secs=True)})
    stv._raises("deadline", lambda: verify_incident_rollback_result(store=b_dl.w.store, effect_proof_locator=b_dl.proof_loc, incident_rollback_result_locator=b_dl.res_loc, signature_verifier=b_dl.w.verifier, expected_capability_registry_key_id=cap_kid, **b_dl.pins))
    ctx_ex = SimpleNamespace(**{k: getattr(ctx_a, k) for k in ("store", "verifier", "require_signed", "allow_unpinned")}, model=ctx_a.model, load_dict=lambda loc, sch, ks=None, *, label: {**ctx_a.load_dict(loc, sch, ks, label=label), "valid_until_utc": "2026-12-01T14:00:00Z"} if sch == LIVE_CERTIFICATION_CERTIFICATE_SCHEMA else ctx_a.load_dict(loc, sch, ks, label=label))
    stv._raises("certificate or registry snapshot expired", lambda: rav._check_op_read_prereqs(ctx_ex, cut_a, adm7b, orig_adm, c7b.candidate_execution, adm_clk, rsnap, label="r15"))
    _expect(verify_incident_rollback_receipt(store=ok_adm.w.store, receipt_locator=ok_adm.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_adm.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_adm.pins).role_keys_pinned, "promo receipt still ok")
def test_r13_s15_manifest_closure_preserves_none_while_s16_requires_cas_blob(s15_base: SimpleNamespace) -> None:
    w = stv._clone_world(s15_base)
    w.store._blobs.pop(w.cond_ref)
    man = MigrationManifest.from_dict(w.store.get_json_artifact(w.man_loc), require_signed=True)
    ps = OperationalReadProofSet.from_dict(w.store.get_json_artifact(man.slot_locator("operational_read_proof_set")), require_signed=True)
    ctx = S15CheckContext(w.store, w.verifier, True, False, None, None, None, None, None, StdlibParquetLandingCodec(), None)
    drv = compute_manifest_derived_digests(ctx, man, w.man_loc, operational_read_effect_proof_locators=ps.operational_read_effect_proof_locators)
    _expect(w.cond_ref not in {x.object_ref for x in drv.resolved_locator_set}, "S15 manifest closure defaults to conductor_blob_mode='none'")
    with pytest.raises(ClosedValidationError, match="missing"):
        compute_manifest_derived_digests(ctx, man, w.man_loc, operational_read_effect_proof_locators=ps.operational_read_effect_proof_locators, conductor_blob_mode="require")
def test_r29_cert_expiry_invalidation_and_identity_pins(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace, tmp_path: Path) -> None:
    cap_kid, ids = s16_keys["capability_registry_authority"].key_id, ("b-000", "g-000", "g-001", "l-000")
    for kind, frag in (("cert_covering", "not expired before transitioned_at_utc"), ("cert_other", "certificate_locator")):
        b = _build_incident(s15_base, s16_keys, cap_invalidation=True, bad_ev_kind=kind)
        stv._raises(frag, lambda x=b: verify_incident_rollback_result(store=x.w.store, effect_proof_locator=x.proof_loc, incident_rollback_result_locator=x.res_loc, signature_verifier=x.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=x.w.head_loc, **x.pins))
    up_mod = __import__("tests.governance._s15_pass_upstream", fromlist=["CERT_UNTIL"])
    fs_e = FilesystemCellObjectStore(tmp_path / "exp_cert_store"); r_e = stv._build_signed_registry(fs_e, s16_keys)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(up_mod, "CERT_UNTIL", _ms_iso(_T_TOG_MS - 70_000, ).removesuffix(".000000Z") + "Z")
        exp_b = _promo_base(fs_e, seed_s15_cutover_world(tmp_path / "seed_e", fs_e, s16_keys, r_e), s16_keys, s15_base.verifier, r_e)
    ok_exp = _build_incident(exp_b, s16_keys, cap_invalidation=True, bad_ev_kind="cert_covering")
    oh = ok_exp.w.head_loc
    stv._raises("observed_live_certification_head_locator: required", lambda: verify_incident_rollback_result(store=ok_exp.w.store, effect_proof_locator=ok_exp.proof_loc, incident_rollback_result_locator=ok_exp.res_loc, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, **ok_exp.pins))
    _expect(verify_incident_rollback_result(store=ok_exp.w.store, effect_proof_locator=ok_exp.proof_loc, incident_rollback_result_locator=ok_exp.res_loc, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **ok_exp.pins).role_keys_pinned and verify_incident_rollback_receipt(store=ok_exp.w.store, receipt_locator=ok_exp.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **ok_exp.pins).role_keys_pinned, "expired covering cert passes")
    s_rec = stv._clone_store(ok_exp.w.store)
    h1 = s_rec.get_json_artifact(oh); t1 = s_rec.get_json_artifact(ArtifactLocator.from_dict(h1["transition_locator"])); c1 = s_rec.get_json_artifact(ArtifactLocator.from_dict(h1["certificate_locator"]))
    ts_rec = _ms_iso(_T_TOG_MS - 80_000).removesuffix(".000000Z") + "Z"
    t2 = stv._sign_put(s_rec, s16_keys, r_e, {**stv._strip(t1), "transition_kind": "recertification", "previous_head_locator": oh.to_dict(), "finalized_at_utc": ts_rec}, "certification_transition_authority")
    c2 = stv._sign_put(s_rec, s16_keys, r_e, {**stv._strip(c1), "transition_locator": t2.to_dict(), "issued_at_utc": ts_rec, "valid_until_utc": _ms_iso(_T_TOG_MS + 600_000).removesuffix(".000000Z") + "Z"}, "certification_transition_authority")
    stv._sign_put(s_rec, s16_keys, r_e, {**stv._strip(h1), "head_epoch": h1["head_epoch"] + 1, "previous_head_locator": oh.to_dict(), "transition_locator": t2.to_dict(), "certificate_locator": c2.to_dict(), "published_at_utc": ts_rec}, "certification_head_service")
    stv._raises("timely recertification", lambda: verify_incident_rollback_result(store=s_rec, effect_proof_locator=ok_exp.proof_loc, incident_rollback_result_locator=ok_exp.res_loc, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **ok_exp.pins))
    s_inv = stv._clone_store(ok_exp.w.store); sf_i = lambda d, r: stv._sign_put(s_inv, s16_keys, r_e, d, r)
    t2e = sf_i({**stv._strip(t1), "transition_kind": "recertification", "previous_head_locator": oh.to_dict(), "finalized_at_utc": "2026-09-01T00:00:00Z"}, "certification_transition_authority"); c2e = sf_i({**stv._strip(c1), "transition_locator": t2e.to_dict(), "issued_at_utc": ts_rec, "valid_until_utc": ts_rec}, "certification_transition_authority")
    sf_i({**stv._strip(h1), "head_epoch": h1["head_epoch"] + 1, "previous_head_locator": oh.to_dict(), "transition_locator": t2e.to_dict(), "certificate_locator": c2e.to_dict(), "published_at_utc": ts_rec}, "certification_head_service")
    _expect(verify_incident_rollback_result(store=s_inv, effect_proof_locator=ok_exp.proof_loc, incident_rollback_result_locator=ok_exp.res_loc, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **ok_exp.pins).role_keys_pinned, "invalid successor must not block expiry")
    s_st = stv._clone_store(ok_exp.w.store); h2_st, c2_st, _ = make_changed_fp_recert_head(s_st, lambda d, r: stv._sign_put(s_st, s16_keys, r_e, d, r), oh, ts_rec=ts_rec, valid_until_utc=_ms_iso(_T_TOG_MS - 65_000).removesuffix(".000000Z") + "Z", fresh_7b=False)
    _expect(verify_incident_rollback_result(store=s_st, effect_proof_locator=ok_exp.proof_loc, incident_rollback_result_locator=ok_exp.res_loc, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **ok_exp.pins).role_keys_pinned, "stale-7B recert must not block expiry")
    bad_st = _build_incident(SimpleNamespace(**{**vars(exp_b), "base_blobs": dict(s_st._blobs), "head_loc": h2_st, "cert_loc": c2_st}), s16_keys, cap_invalidation=True, bad_ev_kind="cert_covering")
    stv._raises("gate3_selection_receipt_locator differs", lambda: verify_incident_rollback_result(store=bad_st.w.store, effect_proof_locator=bad_st.proof_loc, incident_rollback_result_locator=bad_st.res_loc, signature_verifier=bad_st.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=h2_st, **bad_st.pins))
    s_fp = stv._clone_store(ok_exp.w.store); make_changed_fp_recert_head(s_fp, lambda d, r: stv._sign_put(s_fp, s16_keys, r_e, d, r), oh, ts_rec=ts_rec, valid_until_utc=_ms_iso(_T_TOG_MS + 600_000).removesuffix(".000000Z") + "Z")
    stv._raises("timely recertification", lambda: verify_incident_rollback_result(store=s_fp, effect_proof_locator=ok_exp.proof_loc, incident_rollback_result_locator=ok_exp.res_loc, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **ok_exp.pins))
    s_fp2 = stv._clone_store(ok_exp.w.store); h2_ex, c2_ex, _ = make_changed_fp_recert_head(s_fp2, lambda d, r: stv._sign_put(s_fp2, s16_keys, r_e, d, r), oh, ts_rec=ts_rec, valid_until_utc=_ms_iso(_T_TOG_MS - 65_000).removesuffix(".000000Z") + "Z")
    ok_fp2 = _build_incident(SimpleNamespace(**{**vars(exp_b), "base_blobs": dict(s_fp2._blobs), "head_loc": h2_ex, "cert_loc": c2_ex}), s16_keys, cap_invalidation=True, bad_ev_kind="cert_covering")
    _expect(verify_incident_rollback_result(store=ok_fp2.w.store, effect_proof_locator=ok_fp2.proof_loc, incident_rollback_result_locator=ok_fp2.res_loc, signature_verifier=ok_fp2.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=h2_ex, **ok_fp2.pins).role_keys_pinned and verify_incident_rollback_receipt(store=ok_fp2.w.store, receipt_locator=ok_fp2.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_fp2.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=h2_ex, **ok_fp2.pins).role_keys_pinned, "expired changed-fp recert head passes")
    stv._raises("verifier_build_digest", lambda: verify_incident_rollback_result(store=ok_exp.w.store, effect_proof_locator=ok_exp.proof_loc, incident_rollback_result_locator=ok_exp.res_loc, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **{**ok_exp.pins, "expected_gate4_verifier_identity": replace(ok_exp.pins["expected_gate4_verifier_identity"], verifier_build_digest="sha256:" + "b" * 64)}))
    stv._raises("binary_digest", lambda: verify_incident_rollback_receipt(store=ok_exp.w.store, receipt_locator=ok_exp.rcpt_loc, observed_injected_query_ids=ids, signature_verifier=ok_exp.w.verifier, expected_capability_registry_key_id=cap_kid, observed_live_certification_head_locator=oh, **{**ok_exp.pins, "expected_validator_identity": replace(ok_exp.pins["expected_validator_identity"], binary_digest="sha256:" + "b" * 64)}))
