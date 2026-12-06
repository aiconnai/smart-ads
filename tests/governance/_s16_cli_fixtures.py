"""Signed Subprojeto 16 stabilization & incident-rollback worlds stored in `FilesystemCellObjectStore`."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
import datetime
from pathlib import Path
import shutil
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.incident_rollback_verification import S16_INCIDENT_ROLLBACK_ROLE_KEYS
from smart_ads.application.stabilization_verification import S16_STABILIZATION_ROLE_KEYS
from smart_ads.contracts import (
    CUTOVER_ROUTING_TARGET, ArtifactLocator, IncidentRollbackReceipt, IncidentRollbackResult, IncidentRollbackTarget,
    P1Integrity, RollbackQueryLog, StabilizationHourBucket, StabilizationPeriodCompletionRecord, canonicalize_jcs,
    compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc,
)
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt,
    sort_artifact_locators,
)
from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent,
)
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord, jcs_id_set_digest
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.governance import _s14_cli_fixtures as s14
from tests.governance._pr45_fixtures import build_key_registry_entry, make_ed25519_keypair, sign_and_store_envelope
from tests.unit._s16_readiness_fixtures import (
    S16_ALL_SIGNER_NAMES, build_s16_registry_entries, make_completion_retention_head, s16_identity_pins, s16_inc_pins, s16_nested_pins,
    s16_ret_pins, seed_s15_cutover_world,
)
from tools.governance import p1
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

Key, write_json = s14.Key, s14.write_json


def dummy_env(tmp: Path) -> tuple[Path, Path]:
    wheel, store = s14.dummy_env(tmp)
    (store / "sha256").mkdir(exist_ok=True)
    return wheel, store


CLI_COMMANDS = ("verify-stabilization-hour-bucket", "verify-stabilization-period-completion", "verify-incident-rollback-result", "verify-incident-rollback-receipt")
VERIFIED = {c: c.removeprefix("verify-").replace("-", "_") + ("_record" if "completion" in c else "") for c in CLI_COMMANDS}
HEAD_PARAM = {"verify-stabilization-hour-bucket": ("bucket_locator", "monitoring_verifier"), "verify-stabilization-period-completion": ("completion_locator", "stabilization_verifier"), "verify-incident-rollback-result": ("incident_rollback_result_locator", "rollback_executor"), "verify-incident-rollback-receipt": ("receipt_locator", "rollback_verifier")}
SIGNER_NAMES = S16_ALL_SIGNER_NAMES
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
T_CUT_US = (s14.T0 + 100_000) * 1000
T_TOG_MS = int((datetime.datetime(2026, 12, 1, 15, 0, 0, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1000)
CUTOVER_TS, SHA_C = "2026-12-01T12:01:40.000000Z", "sha256:" + "c" * 64
EXPIRED_SIGNER, EXPIRED_UNTIL = "monitoring_verifier", "2026-12-01T09:00:00Z"
EXPIRED_PROBE_ROLES = frozenset({"monitoring_verifier", "stabilization_verifier", "rollback_executor", "rollback_verifier", "cutover_authorizer", "consumer_routing_verifier"})
TS_EARLY, TS_LATE = "2026-11-30T12:00:00Z", "2026-12-01T12:00:00Z"
OUTSIDE, TIMELESS = "envelope timestamp outside signer validity interval", "carries no recognized timestamp"
def iso_us(us: int, *, secs: bool = False) -> str: return (_EPOCH + datetime.timedelta(microseconds=us)).strftime("%Y-%m-%dT%H:%M:%SZ" if secs else "%Y-%m-%dT%H:%M:%S.%fZ")
def iso_ms(ms: int) -> str: return iso_us(ms * 1000)
def loc(schema: str, tag: str) -> ArtifactLocator: return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))
def store_names(root: Path) -> set[str]: return s14.store_names(root)
def tamper_object(root: Path, digest_str: str) -> None: s14.tamper_object(root, digest_str)


def copy_store(src_root: Path, dst_root: Path) -> Path:
    if dst_root.exists():
        shutil.rmtree(dst_root)
    shutil.copytree(src_root, dst_root)
    return dst_root


def make_keys(tmp: Path) -> dict[str, Key]:
    return {name: Key(*make_ed25519_keypair(tmp, name)) for name in SIGNER_NAMES}


def _put_registry(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], tmp: Path | None = None, *, epoch: int = 1,
    issued_at_utc: str = "2026-09-01T00:00:00Z", anchor_key: Key | None = None,
    key_until: Mapping[str, str] | None = None, key_from: Mapping[str, str] | None = None,
    role_overrides: Mapping[str, str] | None = None, action_overrides: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
    lifecycle_overrides: Mapping[str, str] | None = None, extra_entries: tuple[Mapping[str, Any], ...] = (), omit_roles: frozenset[str] = frozenset(),
) -> ArtifactLocator:
    anchor, lc_over = anchor_key or keys["trust_anchor"], lifecycle_overrides or {}
    sub_keys = {k: v for k, v in keys.items() if k not in omit_roles} if omit_roles else keys
    entries = [*build_s16_registry_entries(sub_keys, key_until=key_until, key_from=key_from, role_overrides=role_overrides, action_overrides=action_overrides), *extra_entries]
    for e in entries:
        if e["key_id"] in lc_over:
            e["lifecycle_state"] = lc_over[e["key_id"]]
    unsigned = {"$schema": s14.REG_SCHEMA, "trust_anchor_id": "anchor:s16", "epoch": epoch, "issued_at_utc": issued_at_utc,
                "entries": entries, "integrity": {"key_id": anchor.key_id, "key_registry_snapshot_locator": None}}
    signed = p1.sign_envelope(unsigned, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], anchor.pem)
    return store.put_json_artifact(s14.REG_SCHEMA, signed)


def put_key_state_chain(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], regs: list[ArtifactLocator] | tuple[ArtifactLocator, ...], *, cell_id: str = "cell:c1", head_anchor: Key | None = None, epochs: tuple[int, ...] | None = None, valid_until_utc: str = "2028-01-01T00:00:00Z", maximum_age_seconds: int = 600, state_epoch: Any = None,
) -> ArtifactLocator:
    """Build and store signed `current_key_state/v1` and `current_key_state_head/v1` epochs linking `regs`."""
    anchor, prev_state, prev_head = head_anchor or keys["trust_anchor"], None, None
    for idx, r_loc in enumerate(regs, start=1):
        reg, ep = store.get_json_artifact(r_loc), idx if epochs is None else epochs[idx - 1]
        ks = [{"key_id": e["key_id"], "public_key_sha256": e["public_key_sha256"], "lifecycle_state": e["lifecycle_state"]} for e in reg["entries"]]
        iss = reg["issued_at_utc"]
        st_doc = {
            "$schema": "smart_ads/current_key_state/v1", "trust_anchor_id": reg["trust_anchor_id"], "cell_id": cell_id,
            "issued_at_utc": iss, "valid_until_utc": valid_until_utc, "maximum_age_seconds": maximum_age_seconds, "epoch": ep if state_epoch is None else state_epoch,
            "registry_locator": r_loc.to_dict(), "predecessor_state_locator": None if prev_state is None else prev_state.to_dict(),
            "key_states": ks, "integrity": {"key_id": anchor.key_id, "key_registry_snapshot_locator": r_loc.to_dict()},
        }
        prev_state = store.put_json_artifact(st_doc["$schema"], p1.sign_envelope(st_doc, "SMART-ADS:CURRENT-KEY-STATE:V1\n", anchor.pem))
        hd_doc = {
            "$schema": "smart_ads/current_key_state_head/v1", "trust_anchor_id": reg["trust_anchor_id"], "cell_id": cell_id,
            "issued_at_utc": iss, "valid_until_utc": valid_until_utc, "maximum_age_seconds": maximum_age_seconds, "epoch": ep,
            "current_state_locator": prev_state.to_dict(), "current_state_digest": prev_state.content_digest,
            "predecessor_head_locator": None if prev_head is None else prev_head.to_dict(),
            "predecessor_head_digest": None if prev_head is None else prev_head.content_digest,
            "integrity": {"key_id": anchor.key_id, "key_registry_snapshot_locator": r_loc.to_dict()},
        }
        prev_head = store.put_json_artifact(hd_doc["$schema"], p1.sign_envelope(hd_doc, "SMART-ADS:CURRENT-KEY-HEAD:V1\n", anchor.pem))
    if prev_head is None:
        raise ValueError("put_key_state_chain: empty regs")
    return prev_head


def _sign_put(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, doc: Mapping[str, Any], role: str) -> ArtifactLocator:
    key = keys[role]
    body = {k: v for k, v in doc.items() if k != "integrity"}
    _, artifact_loc = sign_and_store_envelope(store, body, key.pem, registry_locator=reg, key_id=key.key_id)
    return artifact_loc


def _make_clk(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, tag: str, ts_us: int, *, unc_ms: int = 10) -> ArtifactLocator:
    issued, until = iso_us(ts_us - 60_000_000, secs=True), iso_us(ts_us + 120_000_000, secs=True)
    return _sign_put(store, keys, reg, ClockAttestation(f"clock:{tag}", iso_us(ts_us), unc_ms, issued, until, 600).to_dict(), "clock")


def _put_readback(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, s15: Mapping[str, Any], tag: str, ts_ms: int) -> ArtifactLocator:
    clk = _make_clk(store, keys, reg, f"rb-{tag}", ts_ms * 1000)
    rb = replace(s15["rb_s"], clock_attestation_locator=clk, captured_at_utc=iso_ms(ts_ms), capture_replay_digest="", integrity=None)
    return _sign_put(store, keys, reg, rb.to_dict(), "hermes_deployment_surface_verifier")


def _put_effect_tail(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
    base: Mapping[str, Any], subj: Mapping[str, Any], link_extra: tuple[str, ArtifactLocator, ArtifactLocator],
    roles: tuple[str, str, str, str], times: tuple[str, str, str, str],
) -> ArtifactLocator:
    nonce, auth, result_loc = link_extra
    r_resv, r_exec, r_cons, r_proof = roles
    t_resv, t_exec, t_cons, t_proof = times
    link = {"authorization_locator": auth.to_dict(), "single_use_nonce": nonce, "subject": subj}
    resv = _sign_put(store, keys, reg, {
        "$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "reservation_id": f"resv:{nonce}",
        "authorization_receipt_digest": auth.content_digest, "reservation_status": "consumed",
        "in_doubt_reason": None, "reserved_at_utc": t_resv,
    }, r_resv)
    exe = _sign_put(store, keys, reg, {
        "$schema": ExecutionReceipt.SCHEMA, **base, **link, "execution_id": f"exec:{nonce}",
        "reservation_locator": resv.to_dict(), "execution_status": "succeeded",
        "action_result_locator": result_loc.to_dict(), "executed_at_utc": t_exec,
    }, r_exec)
    cons = _sign_put(store, keys, reg, {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": f"cons:{nonce}",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest,
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(),
        "single_use_nonce": nonce, "consumption_status": "consumed", "consumed_at_utc": t_cons,
    }, r_cons)
    return _sign_put(store, keys, reg, {
        "$schema": EffectProof.SCHEMA, **base, "effect_proof_id": f"proof:{nonce}",
        "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(),
        "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
        "action_result_locator": result_loc.to_dict(), "verified_at_utc": t_proof,
    }, r_proof)


def _put_bucket(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, s15: Mapping[str, Any],
    bclks: tuple[ArtifactLocator, ArtifactLocator], idx: int, *,
    err: int = 0, gw: int = 100_001, signer: str = "monitoring_verifier", suffix: str = "ok",
) -> ArtifactLocator:
    start, end = compute_stabilization_bucket_window(CUTOVER_TS, idx)
    mid = iso_us(T_CUT_US + idx * 3_600_000_000 + 1_000)
    clk_start, clk_end = bclks
    fk, rt = s15["flag_key"], s15["routing_target"]
    core = {
        "$schema": StabilizationHourBucket.SCHEMA, "bucket_id": f"stab-{idx:03d}-{suffix}", "migration_run_context_locator": s15["run"].to_dict(),
        "cutover_execution_result_locator": s15["cut"].to_dict(), "cutover_execution_result_digest": s15["cut"].content_digest,
        "tripartite_cutover_digest": s15["tri_digest"], "consumer_feature_flag_contract_locator": s15["ff"].to_dict(),
        "ibvi_ads_delegation_contract_locator": s15["del"].to_dict(), "flag_key": fk, "routing_target": rt, "effective_cutover_at_utc": CUTOVER_TS,
        "bucket_index": idx, "bucket_start_at_utc": start, "bucket_end_at_utc": end, "gateway_query_count": gw, "error_count": err,
        "slo_max_error_rate_ppm": 10, "expected_baseline_query_count": 90_000, "baseline_source_ref": "baseline:hourly", "telemetry_source_ref": "telemetry:prom",
        "flag_routing_evidence": [
            {"source_ref": "src:conductor", "observed_flag_key": fk, "observed_flag_enabled": True, "observed_routing_target": rt, "observed_at_utc": start, "clock_attestation_locator": clk_start.to_dict()},
            {"source_ref": "src:hermes", "observed_flag_key": fk, "observed_flag_enabled": True, "observed_routing_target": rt, "observed_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        ],
        "monitor_heartbeat": {"monitor_ref": "mon:health", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        "slo_met": bool(gw > 0 and err * 100_000 < gw), "evaluated_at_utc": end, "clock_attestation_locator": clk_end.to_dict(),
    }
    return _sign_put(store, keys, reg, core, signer)


def _put_incident_branch(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, s15: Mapping[str, Any],
    bad_bucket: ArtifactLocator, swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    pre_clk, prb_clk = _make_clk(store, keys, reg, "inc-pre", (T_TOG_MS - 30_000) * 1000), _make_clk(store, keys, reg, "inc-prb", (T_TOG_MS - 31_000) * 1000)
    fk, rt = s15["flag_key"], s15["routing_target"]
    pre_loc = _sign_put(store, keys, reg, {
        "$schema": RollbackPrestateRecord.SCHEMA, "migration_run_context_locator": s15["run"].to_dict(), "rollback_mode": "incident_rollback",
        "consumer_repository": s15["cut_core"]["consumer_repository"], "consumer_commit_sha": s15["c_sha"],
        "consumer_deployment_readback_locator": s15["cut_rb_loc"].to_dict(), "consumer_deployment_readback_digest": s15["cut_rb_loc"].content_digest,
        "consumer_feature_flag_contract_locator": s15["ff"].to_dict(), "ibvi_ads_delegation_contract_locator": s15["del"].to_dict(), "routing_target": rt,
        "flag_readback_probe": {"flag_key": fk, "observed_enabled": True, "routing_target": rt, "probed_at_utc": iso_ms(T_TOG_MS - 31_000), "probe_clock_attestation_locator": prb_clk.to_dict()},
        "fallback_health_probe": {"probe_target": "legacy_fallback", "healthy": True, "http_status": 200, "probe_latency_ms": 5, "probed_at_utc": iso_ms(T_TOG_MS - 31_000), "probe_clock_attestation_locator": prb_clk.to_dict()},
        "recorded_at_utc": iso_ms(T_TOG_MS - 30_000), "clock_attestation_locator": pre_clk.to_dict(),
    }, "rollback_verifier")
    disqs = sort_artifact_locators((bad_bucket,), field_name="disq")
    subj = IncidentRollbackTarget(
        "incident_rollback_target", s15["run"], s15["cut_proof"], s15["cut"], s15["cut"].content_digest, s15["tri_digest"],
        CUTOVER_TS, disqs, pre_loc, s15["cut_core"]["consumer_repository"], s15["c_sha"], s15["cut_rb_loc"],
        s15["cut_rb_loc"].content_digest, s15["ff"], s15["del"], fk, rt, True,
    ).to_dict()
    base = {"migration_run_context_locator": s15["run"].to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}
    preds = sort_artifact_locators([s15["cut_proof"], s15["cut"], pre_loc, *disqs], field_name="preds")
    auth = _sign_put(store, keys, reg, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:inc-01", "subject": subj, "parameters_digest": SHA_C,
        "predecessor_locators": [p.to_dict() for p in preds], "approving_principal_ref": "principal:inc-01", "single_use_nonce": "nonce-inc-01",
        "issued_at_utc": iso_ms(T_TOG_MS - 20_000), "valid_until_utc": iso_ms(T_TOG_MS + 600_000),
    }, "incident_rollback_authorizer")
    return _finish_incident_artifacts(store, keys, reg, s15, pre_loc, auth, subj, disqs, base, swaps)


def _finish_incident_artifacts(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, s15: Mapping[str, Any],
    pre_loc: ArtifactLocator, auth: ArtifactLocator, subj: dict[str, Any], disqs: tuple[ArtifactLocator, ...],
    base: Mapping[str, Any], swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    c = {k: _make_clk(store, keys, reg, f"ev-{k}", ms * 1000)
         for k, ms in (("tog", T_TOG_MS), ("ack", T_TOG_MS + 100), ("drn", T_TOG_MS + 200),
                       ("rbk", T_TOG_MS + 300), ("res", T_TOG_MS + 350), ("qlog", T_TOG_MS + 600), ("rcpt", T_TOG_MS + 900))}
    ev_c, fk, rt = {"migration_run_context_locator": s15["run"].to_dict(), "rollback_mode": "incident_rollback"}, s15["flag_key"], s15["routing_target"]
    tog = _sign_put(store, keys, reg, {
        "$schema": RollbackToggleEvent.SCHEMA, **ev_c, "authorization_locator": auth.to_dict(), "flag_key": fk, "target_flag_enabled": False,
        "routing_target": rt, "boundary_query_ids": ["b-000"], "toggled_at_utc": iso_ms(T_TOG_MS), "toggle_epoch_ms": T_TOG_MS, "clock_attestation_locator": c["tog"].to_dict(),
    }, "toggle_executor")
    ack = _sign_put(store, keys, reg, {
        "$schema": FeatureFlagAckRecord.SCHEMA, **ev_c, "toggle_event_locator": tog.to_dict(), "flag_key": fk, "observed_flag_enabled": False,
        "routing_target": rt, "observed_boundary_query_ids": ["b-000"], "acked_at_utc": iso_ms(T_TOG_MS + 100), "ack_epoch_ms": T_TOG_MS + 100, "clock_attestation_locator": c["ack"].to_dict(),
    }, "hermes_runtime")
    drn = _sign_put(store, keys, reg, {
        "$schema": RollbackDrainRecord.SCHEMA, **ev_c, "toggle_event_locator": tog.to_dict(), "drained_query_ids": ["b-000", "g-001"],
        "all_inflight_drained": True, "drained_at_utc": iso_ms(T_TOG_MS + 200), "drain_epoch_ms": T_TOG_MS + 200, "clock_attestation_locator": c["drn"].to_dict(),
    }, "routing_runtime")
    rbk = _sign_put(store, keys, reg, {
        "$schema": FeatureFlagReadbackRecord.SCHEMA, **ev_c, "drain_record_locator": drn.to_dict(), "flag_key": fk, "observed_flag_enabled": False,
        "routing_target": rt, "post_drain_confirmed": True, "readback_at_utc": iso_ms(T_TOG_MS + 300), "readback_epoch_ms": T_TOG_MS + 300, "clock_attestation_locator": c["rbk"].to_dict(),
    }, "hermes_runtime")
    s_no = {k: v for k, v in subj.items() if k != "subject_kind"}
    res_loc = _sign_put(store, keys, reg, {
        "$schema": IncidentRollbackResult.SCHEMA, "incident_rollback_result_id": "inc-res-01", **s_no,
        "toggle_event_locator": tog.to_dict(), "feature_flag_ack_locator": ack.to_dict(), "rollback_drain_locator": drn.to_dict(),
        "feature_flag_readback_locator": rbk.to_dict(), "final_flag_enabled": False,
        "effective_legacy_path_transition_at_utc": iso_ms(T_TOG_MS + 250), "completed_at_utc": iso_ms(T_TOG_MS + 350), "clock_attestation_locator": c["res"].to_dict(),
    }, swaps.get("verify-incident-rollback-result", "rollback_executor"))
    proof = _put_effect_tail(store, keys, reg, base, subj, ("nonce-inc-01", auth, res_loc),
                             ("reservation_service", "rollback_executor", "consumption_ledger", "readiness_builder"),
                             (iso_ms(T_TOG_MS - 10_000), iso_ms(T_TOG_MS + 400), iso_ms(T_TOG_MS + 450), iso_ms(T_TOG_MS + 500)))
    return _put_receipt_and_qlog(store, keys, reg, s15, pre_loc, (tog, ack, drn, rbk, res_loc, proof, disqs, c["qlog"], c["rcpt"]), swaps)


def _put_receipt_and_qlog(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, s15: Mapping[str, Any],
    pre_loc: ArtifactLocator, bundle: tuple[Any, ...], swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    tog, ack, drn, rbk, res_loc, proof, disqs, q_clk, r_clk = bundle
    entries = sorted([
        {"query_id": "g-000", "dispatch_epoch_ms": T_TOG_MS - 5000, "completion_epoch_ms": T_TOG_MS - 4990, "route": "gateway", "latency_ms": 10, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "g-001", "dispatch_epoch_ms": T_TOG_MS - 200, "completion_epoch_ms": T_TOG_MS + 50, "route": "gateway", "latency_ms": 250, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "b-000", "dispatch_epoch_ms": T_TOG_MS + 50, "completion_epoch_ms": T_TOG_MS + 150, "route": "legacy", "latency_ms": 100, "status": "ok", "observed_flag_enabled": False, "boundary_member": True},
        {"query_id": "l-000", "dispatch_epoch_ms": T_TOG_MS + 500, "completion_epoch_ms": T_TOG_MS + 510, "route": "legacy", "latency_ms": 10, "status": "ok", "observed_flag_enabled": False, "boundary_member": False},
    ], key=lambda e: (e["query_id"].encode("utf-8"), e["dispatch_epoch_ms"]))
    qlog = _sign_put(store, keys, reg, {
        "$schema": RollbackQueryLog.SCHEMA, "migration_run_context_locator": s15["run"].to_dict(), "rollback_mode": "incident_rollback",
        "toggle_event_locator": tog.to_dict(), "entries": entries, "log_captured_at_utc": iso_ms(T_TOG_MS + 600),
        "clock_attestation_locator": q_clk.to_dict(), "log_entries_digest": s14.jcs_sha256(entries),
    }, "rollback_verifier")
    final_rb = _put_readback(store, keys, reg, s15, "final", T_TOG_MS + 700)
    all_ids = jcs_id_set_digest(("b-000", "g-000", "g-001", "l-000"))
    rcpt = _sign_put(store, keys, reg, {
        "$schema": IncidentRollbackReceipt.SCHEMA, "incident_rollback_receipt_id": "inc-rcpt-01", "migration_run_context_locator": s15["run"].to_dict(),
        "cutover_effect_proof_locator": s15["cut_proof"].to_dict(), "cutover_execution_result_locator": s15["cut"].to_dict(),
        "cutover_execution_result_digest": s15["cut"].content_digest, "tripartite_cutover_digest": s15["tri_digest"],
        "effective_cutover_at_utc": CUTOVER_TS, "disqualifying_evidence_locators": [d.to_dict() for d in disqs],
        "rollback_prestate_locator": pre_loc.to_dict(), "rollback_toggle_event_locator": tog.to_dict(), "feature_flag_ack_locator": ack.to_dict(),
        "rollback_drain_locator": drn.to_dict(), "feature_flag_readback_locator": rbk.to_dict(), "rollback_query_log_locator": qlog.to_dict(),
        "incident_rollback_result_locator": res_loc.to_dict(), "incident_rollback_effect_proof_locator": proof.to_dict(),
        "final_legacy_readback_locator": final_rb.to_dict(), "final_legacy_readback_digest": final_rb.content_digest,
        "gateway_id_set_digest": jcs_id_set_digest(("g-000", "g-001")), "transition_probe_id_set_digest": jcs_id_set_digest(("b-000",)),
        "legacy_id_set_digest": jcs_id_set_digest(("l-000",)), "injected_id_set_digest": all_ids, "completed_id_set_digest": all_ids,
        "gateway_success_count": 2, "legacy_success_count": 1, "transition_probe_count": 1, "transition_duration_ms": 200,
        "final_flag_enabled": False, "write_plane_and_ibvi_ads_preserved": True, "missing_count": 0, "duplicate_count": 0,
        "disallowed_route_count": 0, "error_count": 0, "effective_legacy_path_transition_at_utc": iso_ms(T_TOG_MS + 250),
        "completed_at_utc": iso_ms(T_TOG_MS + 900), "clock_attestation_locator": r_clk.to_dict(),
    }, swaps.get("verify-incident-rollback-receipt", "rollback_verifier"))
    return {"inc_res": res_loc, "inc_proof": proof, "inc_rcpt": rcpt}


@dataclass(frozen=True)
class S16World:
    """Immutable handle on a seeded signed S16 store; `params_for` yields the worker params per CLI command."""
    root: Path
    keys: Mapping[str, Key]
    registry_loc: ArtifactLocator
    locs: Mapping[str, ArtifactLocator]
    head_loc: ArtifactLocator | None = None
    ret_head_loc: ArtifactLocator | None = None

    @property
    def registry_digest(self) -> str:
        return self.registry_loc.content_digest

    def sign_clock(self, tag: str, ts_us: int, unc: int = 250) -> dict[str, Any]:
        key = self.keys["clock"]
        issued, until = iso_us(ts_us - 60_000_000, secs=True), iso_us(ts_us + 120_000_000, secs=True)
        body = {**ClockAttestation(f"clock:{tag}", iso_us(ts_us), unc, issued, until, 600).to_dict(),
                "integrity": P1Integrity(key.key_id, self.registry_loc).to_dict()}
        return p1.sign_envelope(body, PR45_CLI_P1_DOMAIN_PREFIXES["smart_ads/clock_attestation/v1"], key.pem)

    def params_for(self, cmd: str) -> dict[str, Any]:
        outer_us = T_CUT_US + 400 * 3_600_000_000
        common = {"expected_clock_key_id": self.keys["clock"].key_id, **s16_nested_pins(self.keys), **s16_identity_pins(as_dict=True),
                  "previous_clock": self.sign_clock("outer-prev", outer_us - 60_000_000), "clock": self.sign_clock("outer-cur", outer_us)}
        if cmd in ("verify-stabilization-hour-bucket", "verify-stabilization-period-completion"):
            roles = {r: self.keys[r].key_id for r in S16_STABILIZATION_ROLE_KEYS}
            if cmd == "verify-stabilization-hour-bucket":
                return {**common, "role_key_ids": roles, "bucket_locator": self.locs["bucket_0"].to_dict(), "cutover_effect_proof_locator": self.locs["cut_proof"].to_dict()}
            rh = None if self.ret_head_loc is None else self.ret_head_loc.to_dict()
            return {**common, "role_key_ids": roles, **s16_inc_pins(self.keys), **s16_ret_pins(self.keys), "completion_locator": self.locs["comp"].to_dict(), "observed_incident_rollback_locators": [], "retention_root_set_head_locator": rh}
        roles = {r: self.keys[r].key_id for r in S16_INCIDENT_ROLLBACK_ROLE_KEYS}
        if cmd == "verify-incident-rollback-result":
            return {**common, "role_key_ids": roles, "effect_proof_locator": self.locs["inc_proof"].to_dict(), "incident_rollback_result_locator": self.locs["inc_res"].to_dict()}
        return {**common, "role_key_ids": roles, "receipt_locator": self.locs["inc_rcpt"].to_dict(), "observed_injected_query_ids": ["b-000", "g-000", "g-001", "l-000"]}


def seed_s16_world(
    tmp: Path, keys: Mapping[str, Key], *, include_completion: bool = True, include_incident: bool = True,
    signer: Mapping[str, str] | None = None, key_until: Mapping[str, str] | None = None, key_from: Mapping[str, str] | None = None,
    role_overrides: Mapping[str, str] | None = None, action_overrides: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
) -> S16World:
    """Seed a signed S16 store (`include_completion` / `include_incident` select clean stabilization or incident branch)."""
    root = tmp / "store"
    store, swaps = FilesystemCellObjectStore(root), dict(signer or {})
    reg = _put_registry(store, keys, tmp / "anchor_keys", key_until=key_until, key_from=key_from, role_overrides=role_overrides, action_overrides=action_overrides)
    head_loc = put_key_state_chain(store, keys, [reg])
    s15 = seed_s15_cutover_world(tmp / "s15", store, keys, reg)
    bclks = [_make_clk(store, keys, reg, f"bclk-{i}", T_CUT_US + i * 3_600_000_000) for i in range(337 if include_completion else 2)]
    b_role = swaps.get("verify-stabilization-hour-bucket", "monitoring_verifier")
    buckets = [_put_bucket(store, keys, reg, s15, (bclks[i], bclks[i + 1]), i, signer=b_role if i == 0 else "monitoring_verifier") for i in range(336 if include_completion else 1)]
    locs: dict[str, ArtifactLocator] = {"bucket_0": buckets[0], "cut_loc": s15["cut"], "cut_proof": s15["cut_proof"]}
    ret_head: ArtifactLocator | None = None
    if include_completion:
        end = compute_stabilization_coverage_end_utc(CUTOVER_TS)
        locs["comp"] = _sign_put(store, keys, reg, {
            "$schema": StabilizationPeriodCompletionRecord.SCHEMA, "completion_id": "comp-s16-01",
            "migration_run_context_locator": s15["run"].to_dict(), "cutover_effect_proof_locator": s15["cut_proof"].to_dict(),
            "cutover_execution_result_locator": s15["cut"].to_dict(), "cutover_execution_result_digest": s15["cut"].content_digest,
            "tripartite_cutover_digest": s15["tri_digest"], "consumer_feature_flag_contract_locator": s15["ff"].to_dict(),
            "ibvi_ads_delegation_contract_locator": s15["del"].to_dict(), "flag_key": s15["flag_key"],
            "routing_target": s15["routing_target"], "effective_cutover_at_utc": CUTOVER_TS,
            "coverage_start_at_utc": CUTOVER_TS, "coverage_end_at_utc": end,
            "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": 336, "gap_count": 0,
            "completed_at_utc": end, "clock_attestation_locator": bclks[336].to_dict(),
        }, swaps.get("verify-stabilization-period-completion", "stabilization_verifier"))
        ret_head, locs["ret_gen"] = make_completion_retention_head(store, lambda d, r: _sign_put(store, keys, reg, d, r), keys, reg, run_loc=s15["run"], comp_loc=locs["comp"], issued_at_utc=end, head_signer=swaps.get("retention_root_set_service", "retention_root_set_service"), root_signer=swaps.get("retention_authority", "retention_authority"))
    if include_incident:
        bad_bucket = _put_bucket(store, keys, reg, s15, (bclks[0], bclks[1]), 0, err=1, gw=100_000, suffix="disq")
        locs.update(_put_incident_branch(store, keys, reg, s15, bad_bucket, swaps))
    return S16World(root, keys, reg, locs, head_loc=head_loc, ret_head_loc=ret_head)


def signed_envelope(w: S16World, body: Mapping[str, Any], signer: str) -> dict[str, Any]:
    key = w.keys[signer]
    unsigned = {**body, "integrity": P1Integrity(key.key_id, w.registry_loc).to_dict()}
    return p1.sign_envelope(unsigned, PR45_CLI_P1_DOMAIN_PREFIXES[str(body["$schema"])], key.pem)


def seed_multi_epoch_s16_world(tmp: Path, keys: Mapping[str, Key]) -> tuple[S16World, dict[int, ArtifactLocator]]:
    """Seed an S16 world whose upstream history spans same-anchor epochs 1..4."""
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    r1 = _put_registry(store, keys, epoch=1, issued_at_utc="2026-09-01T00:00:00Z")
    r2 = _put_registry(store, keys, epoch=2, issued_at_utc="2026-09-01T18:00:00Z")
    r3 = _put_registry(store, keys, epoch=3, issued_at_utc="2026-09-05T00:00:00Z")
    r4 = _put_registry(store, keys, epoch=4, issued_at_utc="2026-09-10T00:00:00Z")
    timeless_reg = {
        "smart_ads/gate2_authority_policy/v1": r1, "smart_ads/protected_merge_evidence/v1": r1,
        "smart_ads/pipeboard_phase1_contract/v1": r3, "smart_ads/expected_resource_inventory/v1": r3,
    }
    def _pick_epoch(doc: Any, default: ArtifactLocator) -> ArtifactLocator:
        if isinstance(doc, Mapping):
            ts = [v for k, v in doc.items() if isinstance(v, str) and k not in ("valid_until_utc", "shadow_authorization_expires_at_utc") and (k.endswith("_at_utc") or k in ("now_utc", "created_at", "generated_at", "certificate_issued_at_utc"))]
            if ts:
                t = max(ts)
                return r1 if t < "2026-09-01T18:00:00Z" else (r2 if t < "2026-09-05T00:00:00Z" else (r3 if t < "2026-09-10T00:00:00Z" else r4))
            return timeless_reg.get(str(doc.get("$schema", "")), default)
        return default
    s15 = seed_s15_cutover_world(tmp / "s15", store, keys, r4, reg_by_schema={"_picker": _pick_epoch})
    head_loc = put_key_state_chain(store, keys, [r1, r2, r3, r4])
    bclks = (_make_clk(store, keys, r4, "me-b0", T_CUT_US), _make_clk(store, keys, r4, "me-b1", T_CUT_US + 3_600_000_000))
    b0 = _put_bucket(store, keys, r4, s15, bclks, 0)
    return S16World(root, keys, r4, {"bucket_0": b0, "cut_loc": s15["cut"], "cut_proof": s15["cut_proof"]}, head_loc=head_loc), {1: r1, 2: r2, 3: r3, 4: r4}


def seed_r15_prehead_rotation_world(tmp: Path, keys: Mapping[str, Key]) -> dict[str, Any]:
    """Seed epochs 1..4 with pre-head r1..r2, anchor2 spoofing, DDO revocation at r3, and mid-hour r4 rotation."""
    import base64, hashlib
    root, ta_e = tmp / "store", next(e for e in build_s16_registry_entries(keys) if e["role"] == "trust_anchor")
    store, rev_ddo = FilesystemCellObjectStore(root), {keys["delivery_decision_owner"].key_id: "revoked"}
    no_ks = {"trust_anchor": tuple((a["schema"], a["action"]) for a in ta_e["allowed_actions"] if "current_key_state" not in a["schema"])}
    a2 = Key(*make_ed25519_keypair(tmp, "anchor2"))
    a2_e = {**ta_e, "key_id": a2.key_id, "public_key_sha256": f"sha256:{hashlib.sha256(a2.raw32).hexdigest()}", "public_key_base64": base64.b64encode(a2.raw32).decode("ascii")}
    r1 = _put_registry(store, keys, epoch=1, issued_at_utc="2026-09-01T00:00:00Z", action_overrides=no_ks, extra_entries=(a2_e,))
    r2 = _put_registry(store, keys, epoch=2, issued_at_utc="2026-10-30T00:00:00Z", action_overrides=no_ks, extra_entries=(a2_e,))
    r3 = _put_registry(store, keys, epoch=3, issued_at_utc="2026-11-01T02:00:00Z", lifecycle_overrides=rev_ddo, extra_entries=(a2_e,))
    r4 = _put_registry(store, keys, epoch=4, issued_at_utc="2026-12-01T12:30:00Z", lifecycle_overrides=rev_ddo, extra_entries=(a2_e,))
    tless = {"smart_ads/gate2_authority_policy/v1": r1, "smart_ads/protected_merge_evidence/v1": r1, "smart_ads/pipeboard_phase1_contract/v1": r3, "smart_ads/expected_resource_inventory/v1": r3}
    def _pick(doc: Any, default: ArtifactLocator) -> ArtifactLocator:
        if isinstance(doc, Mapping):
            ts = [v for k, v in doc.items() if isinstance(v, str) and k not in ("valid_until_utc", "shadow_authorization_expires_at_utc") and (k.endswith("_at_utc") or k in ("now_utc", "created_at", "generated_at", "certificate_issued_at_utc"))]
            if ts:
                t = max(ts)
                return r1 if t < "2026-10-30T00:00:00Z" else (r2 if t < "2026-11-01T02:00:00Z" else r3)
            return tless.get(str(doc.get("$schema", "")), default)
        return default
    s15 = seed_s15_cutover_world(tmp / "s15", store, keys, r3, reg_by_schema={"_picker": _pick})
    h_ok = put_key_state_chain(store, keys, [r3, r4])
    h_gap = put_key_state_chain(store, keys, [r3, r4], epochs=(1, 3))
    h_bad_anc = put_key_state_chain(store, keys, [r4], head_anchor=a2)
    b0 = _put_bucket(store, keys, r4, s15, (_make_clk(store, keys, r3, "r15-b0", T_CUT_US), _make_clk(store, keys, r4, "r15-b1", T_CUT_US + 3_600_000_000)), 0)
    w = S16World(root, keys, r4, {"bucket_0": b0, "cut_loc": s15["cut"], "cut_proof": s15["cut_proof"]}, head_loc=h_ok)
    return {"w": w, "r1": r1, "r2": r2, "r3": r3, "r4": r4, "h_ok": h_ok, "h_gap": h_gap, "h_bad_anc": h_bad_anc, "a2": a2}


def seed_r16_late_key_and_bad_window(tmp: Path, keys: Mapping[str, Key]) -> dict[str, Any]:
    """Seed late-introduced active key lineage plus expired/zero-age key-state heads."""
    st = FilesystemCellObjectStore(tmp / "r16_store")
    r1 = _put_registry(st, keys, epoch=1, issued_at_utc="2026-09-01T00:00:00Z", omit_roles=frozenset({"delivery_decision_owner"}))
    r2 = _put_registry(st, keys, epoch=2, issued_at_utc="2026-09-05T00:00:00Z")
    r3 = _put_registry(st, keys, epoch=3, issued_at_utc="2026-09-10T00:00:00Z", lifecycle_overrides={keys["delivery_decision_owner"].key_id: "revoked"})
    ddo, sch = keys["delivery_decision_owner"], "smart_ads/delivery_mode_decision_receipt/v1"
    env_l = p1.sign_envelope({"$schema": sch, "decided_at_utc": "2026-09-06T00:00:00Z", "integrity": P1Integrity(ddo.key_id, r2).to_dict()}, PR45_CLI_P1_DOMAIN_PREFIXES[sch], ddo.pem)
    return {
        "root": tmp / "r16_store", "r1": r1, "r3": r3, "env_l": env_l,
        "h_late": put_key_state_chain(st, keys, [r1, r2, r3]),
        "h_bad_unt": put_key_state_chain(st, keys, [r1], valid_until_utc="2026-08-31T00:00:00Z"),
        "h_bad_age": put_key_state_chain(st, keys, [r1], maximum_age_seconds=0),
        "h_bool_ep": put_key_state_chain(st, keys, [r1], state_epoch=True),
    }


_PROBE_TAIL = '''def _op_probe_registry_pinned(ctx):
    grants = {k: tuple(tuple(g) for g in gs) for k, gs in (ctx["params"].get("required_grants") or {}).items()}
    pinned = _RegistryPinnedVerifier(ctx["verifier"], ctx["params"]["digest"], expected_pins=ctx["params"].get("expected_pins"), required_grants=grants, head_digest=ctx["params"].get("head_digest"), pre_head_digests=tuple(ctx["params"].get("pre_heads") or ()), verified_name=ctx["params"].get("verified_name"))
    out = []
    for item in ctx["params"]["envelopes"]:
        try:
            pinned.verify_p1_envelope_signature(envelope=item["envelope"], domain_prefix=item["domain_prefix"], store=ctx["store"])
            out.append("PASS")
        except ClosedValidationError as exc:
            out.append(str(exc))
    return {"status": "PASS", "results": out}
if __name__ == "__main__":
    raise SystemExit(_run_post_cutover_worker_main({**POST_CUTOVER_ACTION_HANDLERS, "probe_registry_pinned": _op_probe_registry_pinned}))
'''


def probe_ops_source(worker_src: str) -> str:
    head, sep, _ = worker_src.rpartition('if __name__ == "__main__":')
    if not sep:
        raise ValueError("worker source has no __main__ dispatcher")
    return head + _PROBE_TAIL


def timestamp_probe_cases(w: S16World) -> list[tuple[str, dict[str, Any], str]]:
    """Probe top-level S16 instants, nested dict/list timestamps, timeless fail-closed and excluded expiries."""
    def env(name: str, signer: str, **fields: Any) -> dict[str, Any]:
        return signed_envelope(w, {"$schema": f"smart_ads/{name}/v1", **fields}, signer)

    m = "monitoring_verifier"
    return [
        ("bucket.evaluated_at_utc late", env("stabilization_hour_bucket", m, evaluated_at_utc=TS_LATE), OUTSIDE),
        ("bucket.evaluated_at_utc early", env("stabilization_hour_bucket", m, evaluated_at_utc=TS_EARLY), "PASS"),
        ("completion.completed_at_utc late", env("stabilization_period_completion_record", "stabilization_verifier", completed_at_utc=TS_LATE), OUTSIDE),
        ("completion.effective_cutover_at_utc historical ignored", env("stabilization_period_completion_record", "stabilization_verifier", completed_at_utc=TS_EARLY, effective_cutover_at_utc="2024-06-01T00:00:00Z"), "PASS"),
        ("incident_result.transition late", env("incident_rollback_result", "rollback_executor", completed_at_utc=TS_EARLY, effective_legacy_path_transition_at_utc=TS_LATE), OUTSIDE),
        ("incident_receipt.completed_at_utc late", env("incident_rollback_receipt", "rollback_verifier", completed_at_utc=TS_LATE), OUTSIDE),
        ("bucket.monitor_heartbeat.heartbeat_at_utc late", env("stabilization_hour_bucket", m, evaluated_at_utc=TS_EARLY, monitor_heartbeat={"heartbeat_at_utc": TS_LATE}), "PASS"),
        ("bucket.flag_routing_evidence[*].observed_at_utc late", env("stabilization_hour_bucket", m, evaluated_at_utc=TS_EARLY, flag_routing_evidence=[{"observed_at_utc": TS_EARLY}, {"observed_at_utc": TS_LATE}]), "PASS"),
        ("prestate.flag_readback_probe.probed_at_utc late", env("rollback_prestate_record", "rollback_verifier", rollback_mode="incident_rollback", recorded_at_utc=TS_EARLY, flag_readback_probe={"probed_at_utc": TS_LATE}), OUTSIDE),
        ("prestate.fallback_health_probe.probed_at_utc late", env("rollback_prestate_record", "rollback_verifier", rollback_mode="incident_rollback", recorded_at_utc=TS_EARLY, fallback_health_probe={"probed_at_utc": TS_LATE}), OUTSIDE),
        ("bucket without timestamp fails closed", env("stabilization_hour_bucket", m, bucket_id="x"), TIMELESS),
        ("authorization future valid_until_utc ignored", env("authorization_receipt", "cutover_authorizer", action="cutover_execution", issued_at_utc=TS_EARLY, valid_until_utc=TS_LATE), "PASS"),
        ("timeless schema passes", env("consumer_feature_flag_contract", "consumer_routing_verifier", flag_key="f"), "PASS"),
    ]


def seed_r20_receipt_rollover_world(tmp: Path, keys: Mapping[str, Key]) -> tuple[S16World, ArtifactLocator, ArtifactLocator, Key, S16World]:
    """Seed epoch-1 rollback records finalized by epoch-2 `IncidentRollbackReceipt` with rotated verifier, executor, and clock keys."""
    w1 = seed_s16_world(tmp / "roll_rcpt", keys, include_completion=False, include_incident=True)
    st = FilesystemCellObjectStore(w1.root)
    rv_new, re_new = Key(*make_ed25519_keypair(tmp / "r20_rot", "rollback_verifier_v2")), Key(*make_ed25519_keypair(tmp / "r20_rot_ex", "rollback_executor_v2"))
    clk_new, crv_new = Key(*make_ed25519_keypair(tmp / "r20_rot_clk", "clock_v2")), Key(*make_ed25519_keypair(tmp / "r20_rot_crv", "consumer_routing_v2"))
    mk_ent = lambda k, role, acts: build_key_registry_entry(key_id=k.key_id, raw32=k.raw32, actions=acts, role=role, valid_from_utc="2025-01-01T00:00:00Z", valid_until_utc="2028-01-01T00:00:00Z")
    base_ex = (mk_ent(rv_new, "rollback_verifier", (("smart_ads/incident_rollback_receipt/v1", "sign"),)), mk_ent(re_new, "rollback_executor", (("smart_ads/execution_receipt/v1", "incident_rollback"), ("smart_ads/incident_rollback_result/v1", "sign"))), mk_ent(clk_new, "clock", (("smart_ads/clock_attestation/v1", "sign"),)))
    lc_rev = {keys[r].key_id: "revoked" for r in ("rollback_verifier", "rollback_executor", "clock")}
    ao = {"rollback_verifier": (("smart_ads/incident_rollback_receipt/v1", "sign"),)}
    reg_2 = _put_registry(st, keys, epoch=2, issued_at_utc="2026-12-01T15:00:01Z", action_overrides=ao, lifecycle_overrides=lc_rev, extra_entries=base_ex)
    crv_e = mk_ent(crv_new, "consumer_routing_verifier", (("smart_ads/consumer_feature_flag_contract/v1", "sign"), ("smart_ads/ibvi_ads_delegation_contract/v1", "sign")))
    reg_crv = _put_registry(st, keys, epoch=2, issued_at_utc="2026-12-01T15:00:02Z", action_overrides=ao, lifecycle_overrides={**lc_rev, keys["consumer_routing_verifier"].key_id: "revoked"}, extra_entries=(*base_ex, crv_e))
    keys2 = {**keys, "rollback_verifier": rv_new, "rollback_executor": re_new, "clock": clk_new}
    head_2, head_crv = put_key_state_chain(st, keys, [w1.registry_loc, reg_2]), put_key_state_chain(st, keys, [w1.registry_loc, reg_crv])
    rcpt_ts, stale_rcpt = iso_ms(T_TOG_MS + 65_000), w1.locs["inc_rcpt"]
    r_clk2 = _make_clk(st, keys2, reg_2, "rcpt-ep2", (T_TOG_MS + 65_000) * 1000)
    r_clk_c = _make_clk(st, keys2, reg_crv, "rcpt-ep2-crv", (T_TOG_MS + 65_000) * 1000)
    ep2_base = {k: v for k, v in st.get_json_artifact(stale_rcpt).items() if k != "integrity"}
    rcpt_ep2 = _sign_put(st, keys2, reg_2, {**ep2_base, "completed_at_utc": rcpt_ts, "clock_attestation_locator": r_clk2.to_dict()}, "rollback_verifier")
    rcpt_crv = _sign_put(st, keys2, reg_crv, {**ep2_base, "completed_at_utc": rcpt_ts, "clock_attestation_locator": r_clk_c.to_dict()}, "rollback_verifier")
    rev_rcpt = _sign_put(st, keys, reg_2, {**ep2_base, "completed_at_utc": rcpt_ts, "clock_attestation_locator": r_clk2.to_dict()}, "rollback_verifier")
    return S16World(w1.root, keys2, reg_2, {**w1.locs, "inc_rcpt": rcpt_ep2}, head_loc=head_2), stale_rcpt, rev_rcpt, crv_new, S16World(w1.root, keys2, reg_crv, {**w1.locs, "inc_rcpt": rcpt_crv}, head_loc=head_crv)
