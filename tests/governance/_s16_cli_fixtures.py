"""Signed Subprojeto 16 stabilization & incident-rollback worlds for the wheel-backed CLI tests.

Every envelope is signed by real Ed25519 keys from its ADR §12.7 role under one anchor-signed
`key_authorization_registry/v1` snapshot and stored in `FilesystemCellObjectStore`. Both 336-hour
stabilization completion and post-cutover incident rollback branches are seeded cleanly.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import datetime
from pathlib import Path
import shutil
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.application.incident_rollback_verification import S16_INCIDENT_ROLLBACK_ROLE_KEYS
from smart_ads.application.stabilization_verification import S16_STABILIZATION_ROLE_KEYS
from smart_ads.contracts import (
    CUTOVER_EXECUTION_RESULT_SCHEMA, CUTOVER_ROUTING_TARGET, ArtifactLocator, ConsumerDeploymentReadback,
    CutoverTarget, IncidentRollbackReceipt, IncidentRollbackResult, IncidentRollbackTarget, P1Integrity,
    RollbackQueryLog, StabilizationHourBucket, StabilizationPeriodCompletionRecord, canonicalize_jcs,
    compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc,
)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.consumer import TripartiteGitArtifactRef
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof,
    ExecutionReceipt, sort_artifact_locators,
)
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent,
)
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord, jcs_id_set_digest
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.governance import _s14_cli_fixtures as s14
from tests.governance._pr45_fixtures import all_pr45_actions, build_key_registry_entry, make_ed25519_keypair, sign_and_store_envelope
from tools.governance import p1
from tools.governance.pr45_wheel_runner import PR45_CLI_P1_DOMAIN_PREFIXES

Key = s14.Key
write_json, dummy_env = s14.write_json, s14.dummy_env
CLI_COMMANDS = (
    "verify-stabilization-hour-bucket",
    "verify-stabilization-period-completion",
    "verify-incident-rollback-result",
    "verify-incident-rollback-receipt",
)
VERIFIED = dict(zip(CLI_COMMANDS, (
    "stabilization_hour_bucket",
    "stabilization_period_completion_record",
    "incident_rollback_result",
    "incident_rollback_receipt",
)))
HEAD_PARAM = {
    "verify-stabilization-hour-bucket": ("bucket_locator", "monitoring_verifier"),
    "verify-stabilization-period-completion": ("completion_locator", "stabilization_verifier"),
    "verify-incident-rollback-result": ("incident_rollback_result_locator", "rollback_executor"),
    "verify-incident-rollback-receipt": ("receipt_locator", "rollback_verifier"),
}
SIGNER_NAMES = tuple(dict.fromkeys((*S16_STABILIZATION_ROLE_KEYS, *S16_INCIDENT_ROLLBACK_ROLE_KEYS, "clock", "cap_auth")))
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
T_CUT_US = int((datetime.datetime(2026, 12, 1, 10, 15, 30, 123456, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1_000_000)
T_TOG_MS = int((datetime.datetime(2026, 12, 1, 15, 0, 0, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1000)
CUTOVER_TS = "2026-12-01T10:15:30.123456Z"
HEX40, SHA_A, SHA_B, SHA_C = "a" * 40, "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "c" * 64
EXPIRED_SIGNER, EXPIRED_UNTIL = "monitoring_verifier", "2026-12-01T09:00:00Z"
TS_EARLY, TS_LATE = "2026-11-30T12:00:00Z", "2026-12-01T12:00:00Z"
OUTSIDE, TIMELESS = "envelope timestamp outside signer validity interval", "carries no recognized timestamp"


def iso_us(us: int, *, secs: bool = False) -> str:
    dt = _EPOCH + datetime.timedelta(microseconds=us)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ" if secs else "%Y-%m-%dT%H:%M:%S.%fZ")


def iso_ms(ms: int) -> str:
    return iso_us(ms * 1000)


def loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


def store_names(root: Path) -> set[str]:
    return s14.store_names(root)


def copy_store(src_root: Path, dst_root: Path) -> Path:
    if dst_root.exists():
        shutil.rmtree(dst_root)
    shutil.copytree(src_root, dst_root)
    return dst_root


def tamper_object(root: Path, digest_str: str) -> None:
    s14.tamper_object(root, digest_str)


def make_keys(tmp: Path) -> dict[str, Key]:
    """Sixteen pairwise-distinct Ed25519 keys for all S16 roles, clock and cap_auth."""
    out = {}
    for name in SIGNER_NAMES:
        pem, raw32, key_id = make_ed25519_keypair(tmp, name)
        out[name] = Key(pem, raw32, key_id)
    return out


def _put_registry(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], tmp: Path, *, key_until: Mapping[str, str] | None = None,
) -> ArtifactLocator:
    anchor_pem, _, anchor_id = make_ed25519_keypair(tmp, "s16_anchor")
    until = key_until or {}
    entries = [build_key_registry_entry(key_id=k.key_id, raw32=k.raw32, actions=all_pr45_actions(), role=name,
                                        valid_from_utc="2025-01-01T00:00:00Z",
                                        valid_until_utc=until.get(name, "2028-01-01T00:00:00Z"))
               for name, k in keys.items()]
    unsigned = {"$schema": s14.REG_SCHEMA, "trust_anchor_id": "anchor:s16", "epoch": 1, "issued_at_utc": "2026-09-01T00:00:00Z",
                "entries": entries, "integrity": {"key_id": anchor_id, "key_registry_snapshot_locator": None}}
    signed = p1.sign_envelope(unsigned, p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], anchor_pem)
    return store.put_json_artifact(s14.REG_SCHEMA, signed)


def _sign_put(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
              doc: Mapping[str, Any], role: str) -> ArtifactLocator:
    key = keys[role]
    body = {k: v for k, v in doc.items() if k != "integrity"}
    _, artifact_loc = sign_and_store_envelope(store, body, key.pem, registry_locator=reg, key_id=key.key_id)
    return artifact_loc


def _make_clk(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
              tag: str, ts_us: int, *, unc_ms: int = 10) -> ArtifactLocator:
    issued = iso_us(ts_us - 60_000_000, secs=True)
    until = iso_us(ts_us + 120_000_000, secs=True)
    clk = ClockAttestation(f"clock:{tag}", iso_us(ts_us), unc_ms, issued, until, 600)
    return _sign_put(store, keys, reg, clk.to_dict(), "clock")


def _put_readback(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
                  refs: Mapping[str, ArtifactLocator], tag: str, ts_ms: int) -> ArtifactLocator:
    clk = _make_clk(store, keys, reg, f"rb-{tag}", ts_ms * 1000)
    adp = TripartiteGitArtifactRef("adapters/smart_ads.py", "a" * 40, "sha256:" + "d" * 64, refs["ga"])
    flg = TripartiteGitArtifactRef("flags/smart_ads.py", "b" * 40, "sha256:" + "e" * 64, refs["gf"])
    alg = AlgorithmProvenanceIdentity(
        "algorithm:consumer-readback-capture", "1.0.0", refs["gc"], CONSUMER_REPOSITORY, HEX40,
        "tools/capture.py", "c" * 40, "sha256:" + "8" * 64, "cpython-3.12", ConsumerDeploymentReadback.SCHEMA,
    )
    rb = ConsumerDeploymentReadback(
        refs["run"], CONSUMER_REPOSITORY, HEX40, refs["dep"], "rel-s16-01", "sha256:" + "f" * 64,
        clk, iso_ms(ts_ms), alg, "sha256:" + "7" * 64, adp, f"cell-object:{adp.file_content_sha256}",
        flg, f"cell-object:{flg.file_content_sha256}", "smart_ads_live_read_enabled", False, "/legacy", "/ibvi-ads",
        refs["ff"], refs["ff"].content_digest, refs["dg"], refs["dg"].content_digest,
    )
    return _sign_put(store, keys, reg, rb.to_dict(), "consumer_routing_verifier")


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


def _put_cutover_chain(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
                       refs: Mapping[str, ArtifactLocator]) -> tuple[dict[str, Any], ArtifactLocator, ArtifactLocator]:
    cut_res_clk = _make_clk(store, keys, reg, "cut-res", T_CUT_US - 10_000_000)
    cut_pre_clk = _make_clk(store, keys, reg, "cut-pre", T_CUT_US)
    cut_core = {
        "$schema": CUTOVER_EXECUTION_RESULT_SCHEMA, "cutover_result_id": "cut-res-s16",
        "migration_run_context_locator": refs["run"].to_dict(), "gate4_verification_record_locator": refs["g4"].to_dict(),
        "gate4_verification_record_digest": refs["g4"].content_digest, "tripartite_cutover_digest": SHA_B,
        "tenant_ref": "tenant:ibvi", "binding_ref": "binding:main", "consumer_repository": CONSUMER_REPOSITORY,
        "consumer_commit_sha": HEX40, "consumer_feature_flag_contract_locator": refs["ff"].to_dict(),
        "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(), "consumer_deployment_readback_locator": refs["rb"].to_dict(),
        "consumer_deployment_readback_digest": refs["rb"].content_digest, "flag_key": "smart_ads_live_read_enabled",
        "routing_target": CUTOVER_ROUTING_TARGET, "live_certification_head_locator": refs["head"].to_dict(),
        "live_certification_head_epoch": 3, "live_certification_head_digest": refs["head"].content_digest,
        "certified_fingerprint_digest": SHA_C, "reservation_clock_attestation_locator": cut_res_clk.to_dict(),
        "reservation_observed_head_locator": refs["head"].to_dict(), "reservation_observed_certificate_locator": refs["cert"].to_dict(),
        "pre_io_clock_attestation_locator": cut_pre_clk.to_dict(), "pre_io_observed_head_locator": refs["head"].to_dict(),
        "pre_io_observed_certificate_locator": refs["cert"].to_dict(), "effective_cutover_at_utc": CUTOVER_TS,
        "cutover_status": "cutover_completed",
    }
    cut_loc = _sign_put(store, keys, reg, cut_core, "cutover_executor")
    subj = CutoverTarget(
        "cutover_target", refs["run"], refs["man"], SHA_C, refs["mvr"], refs["mvr"].content_digest,
        refs["att"], refs["att"].content_digest, refs["rep"], refs["rep"].content_digest,
        refs["g4"], refs["g4"].content_digest, iso_us(T_CUT_US + 300_000_000), refs["seam"], refs["seam"].content_digest,
        SHA_B, "tenant:ibvi", "binding:main", CONSUMER_REPOSITORY, HEX40, refs["ff"], refs["dg"], refs["rb"],
        refs["rb"].content_digest, "smart_ads_live_read_enabled", CUTOVER_ROUTING_TARGET, refs["head"], 3,
        refs["head"].content_digest, SHA_C, refs["cert"], iso_us(T_CUT_US + 600_000_000, secs=True),
    ).to_dict()
    base = {"migration_run_context_locator": refs["run"].to_dict(), "action": "cutover_execution", "dag_slot": "cutover_effect_proof"}
    auth = _sign_put(store, keys, reg, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:cut-s16", "subject": subj,
        "parameters_digest": SHA_C, "predecessor_locators": [], "approving_principal_ref": "principal:cut-01",
        "single_use_nonce": "nonce-cut-s16", "issued_at_utc": iso_us(T_CUT_US - 20_000_000), "valid_until_utc": iso_us(T_CUT_US + 300_000_000),
    }, "cutover_authorizer")
    proof = _put_effect_tail(
        store, keys, reg, base, subj, ("nonce-cut-s16", auth, cut_loc),
        ("reservation_service", "cutover_executor", "consumption_ledger", "readiness_builder"),
        tuple(iso_us(T_CUT_US - d) for d in (10_000_000, 0, -1_000_000, -2_000_000)),
    )
    return cut_core, cut_loc, proof


def _put_bucket(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, bclks: tuple[ArtifactLocator, ArtifactLocator], idx: int, *,
    err: int = 0, gw: int = 100_001, signer: str = "monitoring_verifier", suffix: str = "ok",
) -> ArtifactLocator:
    start, end = compute_stabilization_bucket_window(CUTOVER_TS, idx)
    mid = iso_us(T_CUT_US + idx * 3_600_000_000 + 1_000)
    clk_start, clk_end = bclks
    slo = bool(gw > 0 and err * 100_000 < gw)
    core = {
        "$schema": StabilizationHourBucket.SCHEMA, "bucket_id": f"stab-{idx:03d}-{suffix}",
        "migration_run_context_locator": refs["run"].to_dict(), "cutover_execution_result_locator": cut_loc.to_dict(),
        "cutover_execution_result_digest": cut_loc.content_digest, "tripartite_cutover_digest": SHA_B,
        "consumer_feature_flag_contract_locator": refs["ff"].to_dict(),
        "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(), "flag_key": "smart_ads_live_read_enabled",
        "routing_target": CUTOVER_ROUTING_TARGET, "effective_cutover_at_utc": CUTOVER_TS, "bucket_index": idx,
        "bucket_start_at_utc": start, "bucket_end_at_utc": end, "gateway_query_count": gw, "error_count": err,
        "slo_max_error_rate_ppm": 10, "expected_baseline_query_count": 90_000, "baseline_source_ref": "baseline:hourly",
        "telemetry_source_ref": "telemetry:prom",
        "flag_routing_evidence": [
            {"source_ref": "src:conductor", "observed_flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": True,
             "observed_routing_target": CUTOVER_ROUTING_TARGET, "observed_at_utc": start, "clock_attestation_locator": clk_start.to_dict()},
            {"source_ref": "src:hermes", "observed_flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": True,
             "observed_routing_target": CUTOVER_ROUTING_TARGET, "observed_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        ],
        "monitor_heartbeat": {"monitor_ref": "mon:health", "healthy": True, "status_code": "healthy",
                              "heartbeat_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        "slo_met": slo, "evaluated_at_utc": end, "clock_attestation_locator": clk_end.to_dict(),
    }
    return _sign_put(store, keys, reg, core, signer)


def _put_incident_branch(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, cut_proof: ArtifactLocator, bad_bucket: ArtifactLocator, swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    pre_clk = _make_clk(store, keys, reg, "inc-pre", (T_TOG_MS - 30_000) * 1000)
    prb_clk = _make_clk(store, keys, reg, "inc-prb", (T_TOG_MS - 31_000) * 1000)
    pre_loc = _sign_put(store, keys, reg, {
        "$schema": RollbackPrestateRecord.SCHEMA, "migration_run_context_locator": refs["run"].to_dict(),
        "rollback_mode": "incident_rollback", "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": HEX40,
        "consumer_deployment_readback_locator": refs["rb"].to_dict(), "consumer_deployment_readback_digest": refs["rb"].content_digest,
        "consumer_feature_flag_contract_locator": refs["ff"].to_dict(), "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(),
        "routing_target": CUTOVER_ROUTING_TARGET,
        "flag_readback_probe": {"flag_key": "smart_ads_live_read_enabled", "observed_enabled": True,
                                "routing_target": CUTOVER_ROUTING_TARGET, "probed_at_utc": iso_ms(T_TOG_MS - 31_000),
                                "probe_clock_attestation_locator": prb_clk.to_dict()},
        "fallback_health_probe": {"probe_target": "legacy_fallback", "healthy": True, "http_status": 200,
                                  "probe_latency_ms": 5, "probed_at_utc": iso_ms(T_TOG_MS - 31_000),
                                  "probe_clock_attestation_locator": prb_clk.to_dict()},
        "recorded_at_utc": iso_ms(T_TOG_MS - 30_000), "clock_attestation_locator": pre_clk.to_dict(),
    }, "rollback_verifier")
    disqs = sort_artifact_locators((bad_bucket,), field_name="disq")
    subj = IncidentRollbackTarget(
        "incident_rollback_target", refs["run"], cut_proof, cut_loc, cut_loc.content_digest, SHA_B, CUTOVER_TS,
        disqs, pre_loc, CONSUMER_REPOSITORY, HEX40, refs["rb"], refs["rb"].content_digest, refs["ff"], refs["dg"],
        "smart_ads_live_read_enabled", CUTOVER_ROUTING_TARGET, True,
    ).to_dict()
    base = {"migration_run_context_locator": refs["run"].to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}
    preds = sort_artifact_locators([cut_proof, cut_loc, pre_loc, *disqs], field_name="preds")
    auth = _sign_put(store, keys, reg, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:inc-01", "subject": subj,
        "parameters_digest": SHA_C, "predecessor_locators": [p.to_dict() for p in preds],
        "approving_principal_ref": "principal:inc-01", "single_use_nonce": "nonce-inc-01",
        "issued_at_utc": iso_ms(T_TOG_MS - 20_000), "valid_until_utc": iso_ms(T_TOG_MS + 600_000),
    }, "incident_rollback_authorizer")
    return _finish_incident_artifacts(store, keys, reg, refs, cut_loc, cut_proof, pre_loc, auth, subj, disqs, base, swaps)


def _finish_incident_artifacts(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, cut_proof: ArtifactLocator, pre_loc: ArtifactLocator, auth: ArtifactLocator,
    subj: dict[str, Any], disqs: tuple[ArtifactLocator, ...], base: Mapping[str, Any], swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    c = {k: _make_clk(store, keys, reg, f"ev-{k}", ms * 1000)
         for k, ms in (("tog", T_TOG_MS), ("ack", T_TOG_MS + 100), ("drn", T_TOG_MS + 200),
                       ("rbk", T_TOG_MS + 300), ("res", T_TOG_MS + 350), ("qlog", T_TOG_MS + 600), ("rcpt", T_TOG_MS + 900))}
    ev_c = {"migration_run_context_locator": refs["run"].to_dict(), "rollback_mode": "incident_rollback"}
    tog = _sign_put(store, keys, reg, {
        "$schema": RollbackToggleEvent.SCHEMA, **ev_c, "authorization_locator": auth.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "target_flag_enabled": False, "routing_target": CUTOVER_ROUTING_TARGET,
        "boundary_query_ids": ["b-000"], "toggled_at_utc": iso_ms(T_TOG_MS), "toggle_epoch_ms": T_TOG_MS,
        "clock_attestation_locator": c["tog"].to_dict(),
    }, "toggle_executor")
    ack = _sign_put(store, keys, reg, {
        "$schema": FeatureFlagAckRecord.SCHEMA, **ev_c, "toggle_event_locator": tog.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": False, "routing_target": CUTOVER_ROUTING_TARGET,
        "observed_boundary_query_ids": ["b-000"], "acked_at_utc": iso_ms(T_TOG_MS + 100), "ack_epoch_ms": T_TOG_MS + 100,
        "clock_attestation_locator": c["ack"].to_dict(),
    }, "hermes_runtime")
    drn = _sign_put(store, keys, reg, {
        "$schema": RollbackDrainRecord.SCHEMA, **ev_c, "toggle_event_locator": tog.to_dict(),
        "drained_query_ids": ["b-000", "g-001"], "all_inflight_drained": True,
        "drained_at_utc": iso_ms(T_TOG_MS + 200), "drain_epoch_ms": T_TOG_MS + 200, "clock_attestation_locator": c["drn"].to_dict(),
    }, "routing_runtime")
    rbk = _sign_put(store, keys, reg, {
        "$schema": FeatureFlagReadbackRecord.SCHEMA, **ev_c, "drain_record_locator": drn.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": False, "routing_target": CUTOVER_ROUTING_TARGET,
        "post_drain_confirmed": True, "readback_at_utc": iso_ms(T_TOG_MS + 300), "readback_epoch_ms": T_TOG_MS + 300,
        "clock_attestation_locator": c["rbk"].to_dict(),
    }, "hermes_runtime")
    s_no = {k: v for k, v in subj.items() if k != "subject_kind"}
    res_loc = _sign_put(store, keys, reg, {
        "$schema": IncidentRollbackResult.SCHEMA, "incident_rollback_result_id": "inc-res-01", **s_no,
        "toggle_event_locator": tog.to_dict(), "feature_flag_ack_locator": ack.to_dict(),
        "rollback_drain_locator": drn.to_dict(), "feature_flag_readback_locator": rbk.to_dict(),
        "final_flag_enabled": False, "effective_legacy_path_transition_at_utc": iso_ms(T_TOG_MS + 250),
        "completed_at_utc": iso_ms(T_TOG_MS + 350), "clock_attestation_locator": c["res"].to_dict(),
    }, swaps.get("verify-incident-rollback-result", "rollback_executor"))
    proof = _put_effect_tail(
        store, keys, reg, base, subj, ("nonce-inc-01", auth, res_loc),
        ("reservation_service", "rollback_executor", "consumption_ledger", "readiness_builder"),
        (iso_ms(T_TOG_MS - 10_000), iso_ms(T_TOG_MS + 400), iso_ms(T_TOG_MS + 450), iso_ms(T_TOG_MS + 500)),
    )
    return _put_receipt_and_qlog(store, keys, reg, refs, cut_loc, cut_proof, pre_loc,
                                 (tog, ack, drn, rbk, res_loc, proof, disqs, c["qlog"], c["rcpt"]), swaps)


def _put_receipt_and_qlog(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, cut_proof: ArtifactLocator, pre_loc: ArtifactLocator, bundle: tuple[Any, ...], swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    tog, ack, drn, rbk, res_loc, proof, disqs, q_clk, r_clk = bundle
    entries = sorted([
        {"query_id": "g-000", "dispatch_epoch_ms": T_TOG_MS - 5000, "completion_epoch_ms": T_TOG_MS - 4990,
         "route": "gateway", "latency_ms": 10, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "g-001", "dispatch_epoch_ms": T_TOG_MS - 200, "completion_epoch_ms": T_TOG_MS + 50,
         "route": "gateway", "latency_ms": 250, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "b-000", "dispatch_epoch_ms": T_TOG_MS + 50, "completion_epoch_ms": T_TOG_MS + 150,
         "route": "legacy", "latency_ms": 100, "status": "ok", "observed_flag_enabled": False, "boundary_member": True},
        {"query_id": "l-000", "dispatch_epoch_ms": T_TOG_MS + 500, "completion_epoch_ms": T_TOG_MS + 510,
         "route": "legacy", "latency_ms": 10, "status": "ok", "observed_flag_enabled": False, "boundary_member": False},
    ], key=lambda e: (e["query_id"].encode("utf-8"), e["dispatch_epoch_ms"]))
    qlog = _sign_put(store, keys, reg, {
        "$schema": RollbackQueryLog.SCHEMA, "migration_run_context_locator": refs["run"].to_dict(),
        "rollback_mode": "incident_rollback", "toggle_event_locator": tog.to_dict(), "entries": entries,
        "log_captured_at_utc": iso_ms(T_TOG_MS + 600), "clock_attestation_locator": q_clk.to_dict(),
        "log_entries_digest": s14.jcs_sha256(entries),
    }, "rollback_verifier")
    final_rb = _put_readback(store, keys, reg, refs, "final", T_TOG_MS + 700)
    rcpt = _sign_put(store, keys, reg, {
        "$schema": IncidentRollbackReceipt.SCHEMA, "incident_rollback_receipt_id": "inc-rcpt-01",
        "migration_run_context_locator": refs["run"].to_dict(), "cutover_effect_proof_locator": cut_proof.to_dict(),
        "cutover_execution_result_locator": cut_loc.to_dict(), "cutover_execution_result_digest": cut_loc.content_digest,
        "tripartite_cutover_digest": SHA_B, "effective_cutover_at_utc": CUTOVER_TS,
        "disqualifying_evidence_locators": [d.to_dict() for d in disqs], "rollback_prestate_locator": pre_loc.to_dict(),
        "rollback_toggle_event_locator": tog.to_dict(), "feature_flag_ack_locator": ack.to_dict(),
        "rollback_drain_locator": drn.to_dict(), "feature_flag_readback_locator": rbk.to_dict(),
        "rollback_query_log_locator": qlog.to_dict(), "incident_rollback_result_locator": res_loc.to_dict(),
        "incident_rollback_effect_proof_locator": proof.to_dict(), "final_legacy_readback_locator": final_rb.to_dict(),
        "final_legacy_readback_digest": final_rb.content_digest,
        "gateway_id_set_digest": jcs_id_set_digest(("g-000", "g-001")),
        "transition_probe_id_set_digest": jcs_id_set_digest(("b-000",)), "legacy_id_set_digest": jcs_id_set_digest(("l-000",)),
        "injected_id_set_digest": jcs_id_set_digest(("b-000", "g-000", "g-001", "l-000")),
        "completed_id_set_digest": jcs_id_set_digest(("b-000", "g-000", "g-001", "l-000")),
        "gateway_success_count": 2, "legacy_success_count": 1, "transition_probe_count": 1,
        "transition_duration_ms": 200, "final_flag_enabled": False, "write_plane_and_ibvi_ads_preserved": True,
        "missing_count": 0, "duplicate_count": 0, "disallowed_route_count": 0, "error_count": 0,
        "effective_legacy_path_transition_at_utc": iso_ms(T_TOG_MS + 250),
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
        common = {
            "expected_clock_key_id": self.keys["clock"].key_id,
            "previous_clock": self.sign_clock("outer-prev", outer_us - 60_000_000),
            "clock": self.sign_clock("outer-cur", outer_us),
        }
        if cmd in ("verify-stabilization-hour-bucket", "verify-stabilization-period-completion"):
            roles = {r: self.keys[r].key_id for r in S16_STABILIZATION_ROLE_KEYS}
            if cmd == "verify-stabilization-hour-bucket":
                return {**common, "role_key_ids": roles, "bucket_locator": self.locs["bucket_0"].to_dict(),
                        "cutover_effect_proof_locator": self.locs["cut_proof"].to_dict()}
            return {**common, "role_key_ids": roles, "completion_locator": self.locs["comp"].to_dict(),
                    "observed_incident_rollback_locators": []}
        roles = {r: self.keys[r].key_id for r in S16_INCIDENT_ROLLBACK_ROLE_KEYS}
        if cmd == "verify-incident-rollback-result":
            return {**common, "role_key_ids": roles, "effect_proof_locator": self.locs["inc_proof"].to_dict(),
                    "incident_rollback_result_locator": self.locs["inc_res"].to_dict()}
        return {**common, "role_key_ids": roles, "receipt_locator": self.locs["inc_rcpt"].to_dict(),
                "observed_injected_query_ids": ["b-000", "g-000", "g-001", "l-000"]}


def seed_s16_world(
    tmp: Path, keys: Mapping[str, Key], *, include_completion: bool = True, include_incident: bool = True,
    signer: Mapping[str, str] | None = None, key_until: Mapping[str, str] | None = None,
) -> S16World:
    """Seed a signed S16 store (`include_completion` / `include_incident` select clean stabilization or incident branch)."""
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    reg = _put_registry(store, keys, tmp / "anchor_keys", key_until=key_until)
    swaps = dict(signer or {})
    refs: dict[str, ArtifactLocator] = {
        "run": loc("smart_ads/migration_run_context/v1", "run"), "ff": loc("smart_ads/consumer_feature_flag_contract/v1", "ff"),
        "dg": loc("smart_ads/ibvi_ads_delegation_contract/v1", "dg"), "head": loc("smart_ads/live_certification_head/v1", "head"),
        "cert": loc("smart_ads/live_certification_certificate/v1", "cert"), "g4": loc("smart_ads/gate4_verification_record/v1", "g4"),
        "man": loc("smart_ads/migration_manifest/v1", "man"), "mvr": loc("smart_ads/manifest_validation_record/v1", "mvr"),
        "att": loc("smart_ads/readiness_attestation/v1", "att"), "rep": loc("smart_ads/effect_proof/v1", "rep"),
        "seam": loc("smart_ads/legacy_seam_release/v1", "seam"), "dep": loc("smart_ads/deployment_config_execution_result/v1", "dep"),
        "ga": loc("smart_ads/git_artifact_provenance/v1", "ga"), "gf": loc("smart_ads/git_artifact_provenance/v1", "gf"),
        "gc": loc("smart_ads/git_artifact_provenance/v1", "gc"),
    }
    refs["rb"] = _put_readback(store, keys, reg, refs, "cut", T_CUT_US // 1000 - 20_000)
    _, cut_loc, cut_proof = _put_cutover_chain(store, keys, reg, refs)
    n_clks = 337 if include_completion else 2
    bclks = [_make_clk(store, keys, reg, f"bclk-{i}", T_CUT_US + i * 3_600_000_000) for i in range(n_clks)]
    b_role = swaps.get("verify-stabilization-hour-bucket", "monitoring_verifier")
    buckets = [_put_bucket(store, keys, reg, refs, cut_loc, (bclks[i], bclks[i + 1]), i,
                           signer=b_role if i == 0 else "monitoring_verifier")
               for i in range(336 if include_completion else 1)]
    locs: dict[str, ArtifactLocator] = {"bucket_0": buckets[0], "cut_loc": cut_loc, "cut_proof": cut_proof}
    if include_completion:
        end = compute_stabilization_coverage_end_utc(CUTOVER_TS)
        comp_loc = _sign_put(store, keys, reg, {
            "$schema": StabilizationPeriodCompletionRecord.SCHEMA, "completion_id": "comp-s16-01",
            "migration_run_context_locator": refs["run"].to_dict(), "cutover_effect_proof_locator": cut_proof.to_dict(),
            "cutover_execution_result_locator": cut_loc.to_dict(), "cutover_execution_result_digest": cut_loc.content_digest,
            "tripartite_cutover_digest": SHA_B, "consumer_feature_flag_contract_locator": refs["ff"].to_dict(),
            "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(), "flag_key": "smart_ads_live_read_enabled",
            "routing_target": CUTOVER_ROUTING_TARGET, "effective_cutover_at_utc": CUTOVER_TS,
            "coverage_start_at_utc": CUTOVER_TS, "coverage_end_at_utc": end,
            "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": 336, "gap_count": 0,
            "completed_at_utc": end, "clock_attestation_locator": bclks[336].to_dict(),
        }, swaps.get("verify-stabilization-period-completion", "stabilization_verifier"))
        locs["comp"] = comp_loc
    if include_incident:
        bad_bucket = _put_bucket(store, keys, reg, refs, cut_loc, (bclks[0], bclks[1]), 0, err=1, gw=100_000, suffix="disq")
        locs.update(_put_incident_branch(store, keys, reg, refs, cut_loc, cut_proof, bad_bucket, swaps))
    return S16World(root, keys, reg, locs)


def signed_envelope(w: S16World, body: Mapping[str, Any], signer: str) -> dict[str, Any]:
    key = w.keys[signer]
    unsigned = {**body, "integrity": P1Integrity(key.key_id, w.registry_loc).to_dict()}
    return p1.sign_envelope(unsigned, PR45_CLI_P1_DOMAIN_PREFIXES[str(body["$schema"])], key.pem)


_WORKER_MAIN = 'if __name__ == "__main__":'
_PROBE_TAIL = """def _op_probe_registry_pinned(ctx):
    pinned = _RegistryPinnedVerifier(ctx["verifier"], ctx["params"]["digest"])
    out = []
    for item in ctx["params"]["envelopes"]:
        try:
            pinned.verify_p1_envelope_signature(envelope=item["envelope"], domain_prefix=item["domain_prefix"], store=ctx["store"])
            out.append("PASS")
        except ClosedValidationError as exc:
            out.append(str(exc))
    return {"status": "PASS", "results": out}


if __name__ == "__main__":
    raise SystemExit(_run_worker_main({**POST_CUTOVER_ACTION_HANDLERS, "probe_registry_pinned": _op_probe_registry_pinned}))
"""


def probe_ops_source(worker_src: str) -> str:
    head, sep, _ = worker_src.rpartition(_WORKER_MAIN)
    if not sep:
        raise ValueError("worker source has no __main__ dispatcher")
    return head + _PROBE_TAIL


def timestamp_probe_cases(w: S16World) -> list[tuple[str, dict[str, Any], str]]:
    """Probe top-level S16 instants, nested dict/list timestamps, timeless fail-closed and excluded expiries."""
    def env(name: str, **fields: Any) -> dict[str, Any]:
        return signed_envelope(w, {"$schema": f"smart_ads/{name}/v1", **fields}, EXPIRED_SIGNER)

    cases: list[tuple[str, dict[str, Any], str]] = [
        ("bucket.evaluated_at_utc late", env("stabilization_hour_bucket", evaluated_at_utc=TS_LATE), OUTSIDE),
        ("bucket.evaluated_at_utc early", env("stabilization_hour_bucket", evaluated_at_utc=TS_EARLY), "PASS"),
        ("completion.coverage_end_at_utc late", env("stabilization_period_completion_record", completed_at_utc=TS_EARLY, coverage_end_at_utc=TS_LATE), OUTSIDE),
        ("incident_result.transition late", env("incident_rollback_result", completed_at_utc=TS_EARLY, effective_legacy_path_transition_at_utc=TS_LATE), OUTSIDE),
        ("incident_receipt.completed_at_utc late", env("incident_rollback_receipt", completed_at_utc=TS_LATE), OUTSIDE),
        ("bucket.monitor_heartbeat.heartbeat_at_utc late", env("stabilization_hour_bucket", evaluated_at_utc=TS_EARLY, monitor_heartbeat={"heartbeat_at_utc": TS_LATE}), OUTSIDE),
        ("bucket.flag_routing_evidence[*].observed_at_utc late", env("stabilization_hour_bucket", evaluated_at_utc=TS_EARLY, flag_routing_evidence=[{"observed_at_utc": TS_EARLY}, {"observed_at_utc": TS_LATE}]), OUTSIDE),
        ("prestate.flag_readback_probe.probed_at_utc late", env("rollback_prestate_record", recorded_at_utc=TS_EARLY, flag_readback_probe={"probed_at_utc": TS_LATE}), OUTSIDE),
        ("prestate.fallback_health_probe.probed_at_utc late", env("rollback_prestate_record", recorded_at_utc=TS_EARLY, fallback_health_probe={"probed_at_utc": TS_LATE}), OUTSIDE),
        ("bucket without timestamp fails closed", env("stabilization_hour_bucket", bucket_id="x"), TIMELESS),
        ("authorization future valid_until_utc ignored", env("authorization_receipt", issued_at_utc=TS_EARLY, valid_until_utc=TS_LATE), "PASS"),
        ("timeless schema passes", env("business_calendar", calendar_id="cal:1"), "PASS"),
    ]
    return cases
