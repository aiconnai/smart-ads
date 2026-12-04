"""Unit tests for post-cutover 336-hour stabilization verifiers over real Ed25519 keys (S16 Wave 2A)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
import datetime
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

import smart_ads.application as app_pkg
from smart_ads.adapters.storage.object_store import InMemoryCellObjectStore
from smart_ads.application import stabilization_verification as sv
from smart_ads.application.stabilization_verification import (
    S16_STABILIZATION_ROLE_KEYS,
    verify_stabilization_hour_bucket,
    verify_stabilization_period_completion,
)
from smart_ads.contracts import (
    ADR_P1_DOMAIN_PREFIXES,
    CUTOVER_EXECUTION_RESULT_SCHEMA,
    CUTOVER_ROUTING_TARGET,
    ArtifactLocator,
    ClosedValidationError,
    CutoverTarget,
    P1Integrity,
    StabilizationHourBucket,
    StabilizationPeriodCompletionRecord,
    canonicalize_jcs,
    compute_stabilization_bucket_window,
    compute_stabilization_coverage_end_utc,
)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
)
from smart_ads.contracts.jcs import jcs_sha256
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations
from tests.unit import test_rollback_verification as rbt
from tools.governance import p1 as gov_p1

_REPO_ROOT = Path(__file__).resolve().parents[2]
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_T_CUT_US = int((datetime.datetime(2026, 12, 1, 10, 15, 30, 123456, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1_000_000)
_CUTOVER_TS = "2026-12-01T10:15:30.123456Z"
_HEX40 = "a" * 40
_SHA_B = "sha256:" + "b" * 64
_SHA_C = "sha256:" + "c" * 64
_SIGNERS = (
    *S16_STABILIZATION_ROLE_KEYS,
    "incident_rollback_authorizer", "rollback_executor", "toggle_executor", "hermes_runtime",
    "routing_runtime", "rollback_verifier", "consumer_routing_verifier", "clock", "cap_auth",
)


def _raises(fragment: str, fn: Callable[[], Any]) -> None:
    with pytest.raises(ClosedValidationError) as info:
        fn()
    _expect(fragment in str(info.value), f"{fragment!r} not in {info.value}")


def _iso_us(us: int, *, secs: bool = False) -> str:
    dt = _EPOCH + datetime.timedelta(microseconds=us)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ" if secs else "%Y-%m-%dT%H:%M:%S.%fZ")


def _loc(schema: str, tag: str) -> ArtifactLocator:
    return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))


@pytest.fixture(scope="module")
def s16_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, rbt._Key]:
    directory, out = tmp_path_factory.mktemp("s16_stab_keys"), {}
    for name in _SIGNERS:
        pem = directory / f"{name}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
        raw32 = gov_p1.raw_public_key_from_pem(pem)
        out[name] = rbt._Key(pem, raw32, gov_p1.key_id_for(raw32))
    return out


def _sign_put(store: InMemoryCellObjectStore, keys: Mapping[str, rbt._Key], reg_loc: ArtifactLocator,
              doc: Mapping[str, Any], role: str) -> ArtifactLocator:
    schema = str(doc["$schema"])
    key = keys[role]
    body = {k: v for k, v in doc.items() if k != "integrity"}
    integ = P1Integrity(key.key_id, reg_loc).to_dict()
    signed = gov_p1.sign_envelope({**body, "integrity": integ}, ADR_P1_DOMAIN_PREFIXES[schema], key.pem)
    return store.put_json_artifact(schema, signed)


def _make_clk(store: InMemoryCellObjectStore, keys: Mapping[str, rbt._Key], reg_loc: ArtifactLocator,
              tag: str, ts_us: int, *, unc_ms: int = 10) -> ArtifactLocator:
    issued = _iso_us(ts_us - 60_000_000, secs=True)
    until = _iso_us(ts_us + 120_000_000, secs=True)
    clk = ClockAttestation(f"clock:{tag}", _iso_us(ts_us), unc_ms, issued, until, 600)
    return _sign_put(store, keys, reg_loc, clk.to_dict(), "clock")


def _cutover_core_dict(
    run_loc: ArtifactLocator, g4_loc: ArtifactLocator, ff_loc: ArtifactLocator, dg_loc: ArtifactLocator,
    rb_loc: ArtifactLocator, head_loc: ArtifactLocator, cert_loc: ArtifactLocator, res_clk: ArtifactLocator, pre_clk: ArtifactLocator,
) -> dict[str, Any]:
    return {
        "$schema": CUTOVER_EXECUTION_RESULT_SCHEMA, "cutover_result_id": "cut-res-s16",
        "migration_run_context_locator": run_loc.to_dict(),
        "gate4_verification_record_locator": g4_loc.to_dict(), "gate4_verification_record_digest": g4_loc.content_digest,
        "tripartite_cutover_digest": _SHA_B, "tenant_ref": "tenant:ibvi", "binding_ref": "binding:main",
        "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": _HEX40,
        "consumer_feature_flag_contract_locator": ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": dg_loc.to_dict(),
        "consumer_deployment_readback_locator": rb_loc.to_dict(), "consumer_deployment_readback_digest": rb_loc.content_digest,
        "flag_key": "smart_ads_live_read_enabled", "routing_target": CUTOVER_ROUTING_TARGET,
        "live_certification_head_locator": head_loc.to_dict(), "live_certification_head_epoch": 3,
        "live_certification_head_digest": head_loc.content_digest, "certified_fingerprint_digest": _SHA_C,
        "reservation_clock_attestation_locator": res_clk.to_dict(), "reservation_observed_head_locator": head_loc.to_dict(),
        "reservation_observed_certificate_locator": cert_loc.to_dict(), "pre_io_clock_attestation_locator": pre_clk.to_dict(),
        "pre_io_observed_head_locator": head_loc.to_dict(), "pre_io_observed_certificate_locator": cert_loc.to_dict(),
        "effective_cutover_at_utc": _CUTOVER_TS, "cutover_status": "cutover_completed",
    }


def _make_cutover_base(keys: Mapping[str, rbt._Key]) -> SimpleNamespace:
    store = InMemoryCellObjectStore()
    reg_loc = store.put_json_artifact("smart_ads/key_authorization_registry/v1", {
        "$schema": "smart_ads/key_authorization_registry/v1", "keys": [k.key_id for k in keys.values()],
    })
    verifier = rbt._Ed25519Verifier(keys)
    run_loc = _loc("smart_ads/migration_run_context/v1", "run")
    ff_loc = _loc("smart_ads/consumer_feature_flag_contract/v1", "ff")
    dg_loc = _loc("smart_ads/ibvi_ads_delegation_contract/v1", "dg")
    rb_loc = _loc("smart_ads/consumer_deployment_readback/v1", "rb")
    head_loc = _loc("smart_ads/live_certification_head/v1", "head")
    cert_loc = _loc("smart_ads/live_certification_certificate/v1", "cert")
    g4_loc = _loc("smart_ads/gate4_verification_record/v1", "g4")
    res_clk = _make_clk(store, keys, reg_loc, "cut-res", _T_CUT_US - 10_000_000)
    pre_clk = _make_clk(store, keys, reg_loc, "cut-pre", _T_CUT_US)
    cut_core = _cutover_core_dict(run_loc, g4_loc, ff_loc, dg_loc, rb_loc, head_loc, cert_loc, res_clk, pre_clk)
    cut_loc = _sign_put(store, keys, reg_loc, cut_core, "cutover_executor")
    return SimpleNamespace(
        store=store, keys=keys, verifier=verifier, reg_loc=reg_loc, run_loc=run_loc,
        ff_loc=ff_loc, dg_loc=dg_loc, rb_loc=rb_loc, head_loc=head_loc, cert_loc=cert_loc,
        g4_loc=g4_loc, cut_loc=cut_loc, cut_core=cut_core,
    )


def _cutover_subject(w: SimpleNamespace) -> dict[str, Any]:
    return CutoverTarget(
        subject_kind="cutover_target",
        migration_run_context_locator=w.run_loc,
        manifest_locator=_loc("smart_ads/migration_manifest/v1", "man"),
        manifest_digest=_SHA_C,
        manifest_validation_record_locator=_loc("smart_ads/manifest_validation_record/v1", "mvr"),
        manifest_validation_record_digest=_loc("smart_ads/manifest_validation_record/v1", "mvr").content_digest,
        readiness_attestation_locator=_loc("smart_ads/readiness_attestation/v1", "att"),
        readiness_attestation_digest=_loc("smart_ads/readiness_attestation/v1", "att").content_digest,
        readiness_attestation_effect_proof_locator=_loc("smart_ads/effect_proof/v1", "rep"),
        readiness_attestation_effect_proof_digest=_loc("smart_ads/effect_proof/v1", "rep").content_digest,
        gate4_verification_record_locator=w.g4_loc,
        gate4_verification_record_digest=w.g4_loc.content_digest,
        gate4_valid_until_utc=_iso_us(_T_CUT_US + 300_000_000),
        legacy_seam_release_locator=_loc("smart_ads/legacy_seam_release/v1", "seam"),
        legacy_seam_release_digest=_loc("smart_ads/legacy_seam_release/v1", "seam").content_digest,
        tripartite_cutover_digest=_SHA_B,
        tenant_ref="tenant:ibvi",
        binding_ref="binding:main",
        consumer_repository=CONSUMER_REPOSITORY,
        consumer_commit_sha=_HEX40,
        consumer_feature_flag_contract_locator=w.ff_loc,
        ibvi_ads_delegation_contract_locator=w.dg_loc,
        consumer_deployment_readback_locator=w.rb_loc,
        consumer_deployment_readback_digest=w.rb_loc.content_digest,
        flag_key="smart_ads_live_read_enabled",
        routing_target=CUTOVER_ROUTING_TARGET,
        live_certification_head_locator=w.head_loc,
        live_certification_head_epoch=3,
        live_certification_head_digest=w.head_loc.content_digest,
        certified_fingerprint_digest=_SHA_C,
        live_certification_certificate_locator=w.cert_loc,
        live_certification_certificate_valid_until_utc=_iso_us(_T_CUT_US + 600_000_000, secs=True),
    ).to_dict()


def _add_cutover_effect(w: SimpleNamespace) -> ArtifactLocator:
    subj = _cutover_subject(w)
    t = tuple(_iso_us(_T_CUT_US - delta) for delta in (20_000_000, -300_000_000, 10_000_000, 0, -1_000_000, -2_000_000))
    base = {"migration_run_context_locator": w.run_loc.to_dict(), "action": "cutover_execution", "dag_slot": "cutover_effect_proof"}
    auth = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:cut-s16",
        "subject": subj, "parameters_digest": _SHA_C, "predecessor_locators": [],
        "approving_principal_ref": "principal:cut-01", "single_use_nonce": "nonce-cut-s16",
        "issued_at_utc": t[0], "valid_until_utc": t[1],
    }, "cutover_authorizer")
    resv = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationReservationRecord.SCHEMA, **base, "reservation_id": "resv:cut-s16",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest,
        "subject": subj, "single_use_nonce": "nonce-cut-s16", "reservation_status": "consumed",
        "in_doubt_reason": None, "reserved_at_utc": t[2],
    }, "reservation_service")
    exe = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": ExecutionReceipt.SCHEMA, **base, "execution_id": "exec:cut-s16",
        "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(),
        "subject": subj, "single_use_nonce": "nonce-cut-s16", "execution_status": "succeeded",
        "action_result_locator": w.cut_loc.to_dict(), "executed_at_utc": t[3],
    }, "cutover_executor")
    cons = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:cut-s16",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest,
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(),
        "single_use_nonce": "nonce-cut-s16", "consumption_status": "consumed", "consumed_at_utc": t[4],
    }, "consumption_ledger")
    return _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:cut-s16",
        "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(),
        "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
        "action_result_locator": w.cut_loc.to_dict(), "verified_at_utc": t[5],
    }, "readiness_builder")


def _make_bucket(w: SimpleNamespace, idx: int, *, err: int = 0, gw: int = 100_001, healthy: bool = True,
                 obs_flag: bool = True, route: str = CUTOVER_ROUTING_TARGET, clk_offset_us: int = 0,
                 signer: str = "monitoring_verifier", suffix: str = "ok") -> ArtifactLocator:
    start, end = compute_stabilization_bucket_window(_CUTOVER_TS, idx)
    end_us = _T_CUT_US + (idx + 1) * 3_600_000_000
    clk = _make_clk(w.store, w.keys, w.reg_loc, f"b-{idx}-{suffix}", end_us + clk_offset_us)
    slo = bool(healthy and obs_flag and route == CUTOVER_ROUTING_TARGET and gw > 0 and err * 100_000 < gw)
    core = {
        "$schema": StabilizationHourBucket.SCHEMA,
        "bucket_id": f"stab-{idx:03d}-{suffix}",
        "migration_run_context_locator": w.run_loc.to_dict(),
        "cutover_execution_result_locator": w.cut_loc.to_dict(),
        "cutover_execution_result_digest": w.cut_loc.content_digest,
        "tripartite_cutover_digest": _SHA_B,
        "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(),
        "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "flag_key": "smart_ads_live_read_enabled",
        "routing_target": route,
        "effective_cutover_at_utc": _CUTOVER_TS,
        "bucket_index": idx,
        "bucket_start_at_utc": start,
        "bucket_end_at_utc": end,
        "gateway_query_count": gw,
        "error_count": err,
        "slo_max_error_rate_ppm": 10,
        "expected_baseline_query_count": 90_000,
        "baseline_source_ref": "baseline:hourly",
        "telemetry_source_ref": "telemetry:prom",
        "flag_routing_evidence": [
            {"source_ref": "src:conductor", "observed_flag_key": "smart_ads_live_read_enabled",
             "observed_flag_enabled": obs_flag, "observed_routing_target": route,
             "observed_at_utc": start, "clock_attestation_locator": clk.to_dict()},
            {"source_ref": "src:hermes", "observed_flag_key": "smart_ads_live_read_enabled",
             "observed_flag_enabled": True, "observed_routing_target": route,
             "observed_at_utc": end, "clock_attestation_locator": clk.to_dict()},
        ],
        "monitor_heartbeat": {
            "monitor_ref": "mon:health", "healthy": healthy,
            "status_code": "healthy" if healthy else "unhealthy", "heartbeat_at_utc": end,
            "clock_attestation_locator": clk.to_dict(),
        },
        "slo_met": slo,
        "evaluated_at_utc": end,
        "clock_attestation_locator": clk.to_dict(),
    }
    return _sign_put(w.store, w.keys, w.reg_loc, core, signer)


@pytest.fixture(scope="module")
def stab_world(s16_keys: dict[str, rbt._Key]) -> SimpleNamespace:
    w = _make_cutover_base(s16_keys)
    w.cut_proof = _add_cutover_effect(w)
    # Build 336 signed buckets sharing one valid covering clock per batch? No, clocks are tiny (~300B) and fast!
    # Wait: compute_stabilization_bucket_window uses start..end; to make each bucket clock contain both [start, end]
    # and end in 1 clock per bucket, `_make_clk` uses `ts_us = end_us` so `end` is inside `[now-unc, now+unc]`,
    # and what about `observed_at_utc = start`? GOOD CATCH!!
    buckets = [_make_bucket_wide_clk(w, i) for i in range(336)]
    end = compute_stabilization_coverage_end_utc(_CUTOVER_TS)
    end_us = _T_CUT_US + 336 * 3_600_000_000
    comp_clk = _make_clk(w.store, s16_keys, w.reg_loc, "comp", end_us)
    comp_core = {
        "$schema": StabilizationPeriodCompletionRecord.SCHEMA,
        "completion_id": "comp-s16-01",
        "migration_run_context_locator": w.run_loc.to_dict(),
        "cutover_effect_proof_locator": w.cut_proof.to_dict(),
        "cutover_execution_result_locator": w.cut_loc.to_dict(),
        "cutover_execution_result_digest": w.cut_loc.content_digest,
        "tripartite_cutover_digest": _SHA_B,
        "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(),
        "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "flag_key": "smart_ads_live_read_enabled",
        "routing_target": CUTOVER_ROUTING_TARGET,
        "effective_cutover_at_utc": _CUTOVER_TS,
        "coverage_start_at_utc": _CUTOVER_TS,
        "coverage_end_at_utc": end,
        "bucket_locators": [b.to_dict() for b in buckets],
        "bucket_count": 336,
        "gap_count": 0,
        "completed_at_utc": end,
        "clock_attestation_locator": comp_clk.to_dict(),
    }
    w.buckets = buckets
    w.comp_loc = _sign_put(w.store, s16_keys, w.reg_loc, comp_core, "stabilization_verifier")
    w.roles = {role: s16_keys[role].key_id for role in S16_STABILIZATION_ROLE_KEYS}
    return w


def _make_bucket_wide_clk(w: SimpleNamespace, idx: int, *, err: int = 0, gw: int = 100_001, healthy: bool = True,
                          obs_flag: bool = True, route: str = CUTOVER_ROUTING_TARGET,
                          signer: str = "monitoring_verifier", suffix: str = "ok") -> ArtifactLocator:
    start, end = compute_stabilization_bucket_window(_CUTOVER_TS, idx)
    start_us = _T_CUT_US + idx * 3_600_000_000
    end_us = start_us + 3_600_000_000
    clk_start = _make_clk(w.store, w.keys, w.reg_loc, f"bs-{idx}-{suffix}", start_us)
    clk_end = _make_clk(w.store, w.keys, w.reg_loc, f"be-{idx}-{suffix}", end_us)
    slo = bool(healthy and obs_flag and gw > 0 and err * 100_000 < gw)
    core = {
        "$schema": StabilizationHourBucket.SCHEMA,
        "bucket_id": f"stab-{idx:03d}-{suffix}",
        "migration_run_context_locator": w.run_loc.to_dict(),
        "cutover_execution_result_locator": w.cut_loc.to_dict(),
        "cutover_execution_result_digest": w.cut_loc.content_digest,
        "tripartite_cutover_digest": _SHA_B,
        "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(),
        "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "flag_key": "smart_ads_live_read_enabled",
        "routing_target": route,
        "effective_cutover_at_utc": _CUTOVER_TS,
        "bucket_index": idx,
        "bucket_start_at_utc": start,
        "bucket_end_at_utc": end,
        "gateway_query_count": gw,
        "error_count": err,
        "slo_max_error_rate_ppm": 10,
        "expected_baseline_query_count": 90_000,
        "baseline_source_ref": "baseline:hourly",
        "telemetry_source_ref": "telemetry:prom",
        "flag_routing_evidence": [
            {"source_ref": "src:conductor", "observed_flag_key": "smart_ads_live_read_enabled",
             "observed_flag_enabled": obs_flag, "observed_routing_target": route,
             "observed_at_utc": start, "clock_attestation_locator": clk_start.to_dict()},
            {"source_ref": "src:hermes", "observed_flag_key": "smart_ads_live_read_enabled",
             "observed_flag_enabled": True, "observed_routing_target": route,
             "observed_at_utc": end, "clock_attestation_locator": clk_end.to_dict()},
        ],
        "monitor_heartbeat": {
            "monitor_ref": "mon:health", "healthy": healthy,
            "status_code": "healthy" if healthy else "unhealthy", "heartbeat_at_utc": end,
            "clock_attestation_locator": clk_end.to_dict(),
        },
        "slo_met": slo,
        "evaluated_at_utc": end,
        "clock_attestation_locator": clk_end.to_dict(),
    }
    return _sign_put(w.store, w.keys, w.reg_loc, core, signer)


def test_module_hygiene_and_exports() -> None:
    src = Path(sv.__file__)
    _expect(not scan_pure_layer_ast_violations(src.read_text(encoding="utf-8"), filename=str(src)), "application purity")
    expect_line_budgets(src, Path(__file__))
    expect_no_asserts(src, Path(__file__))
    for sym in ("verify_stabilization_hour_bucket", "verify_stabilization_period_completion", "S16_STABILIZATION_ROLE_KEYS"):
        _expect(sym in app_pkg.__all__ and hasattr(app_pkg, sym), f"{sym} exported")


def test_verify_stabilization_hour_bucket_pass_and_negatives(stab_world: SimpleNamespace) -> None:
    clk_key = stab_world.keys["clock"].key_id
    res = verify_stabilization_hour_bucket(
        store=stab_world.store, bucket_locator=stab_world.buckets[0],
        cutover_effect_proof_locator=stab_world.cut_proof, role_key_ids=stab_world.roles,
        signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    )
    _expect(res.slo_ok and res.identity_ok and res.role_keys_pinned, "bucket 0 PASS")
    for name, b_loc in (
        ("slo_breach", _make_bucket_wide_clk(stab_world, 2, err=1, gw=100_000, suffix="eb")),
        ("zero_queries", _make_bucket_wide_clk(stab_world, 2, err=0, gw=0, suffix="zq")),
        ("unhealthy_hb", _make_bucket_wide_clk(stab_world, 2, healthy=False, suffix="uh")),
        ("flag_off", _make_bucket_wide_clk(stab_world, 2, obs_flag=False, suffix="fo")),
        ("route_drift", _make_bucket_wide_clk(stab_world, 2, route="/legacy", suffix="rd")),
    ):
        _raises("stabilization", lambda loc=b_loc: verify_stabilization_hour_bucket(
            store=stab_world.store, bucket_locator=loc, cutover_effect_proof_locator=stab_world.cut_proof,
            role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
        ))
        checked = verify_stabilization_hour_bucket(
            store=stab_world.store, bucket_locator=b_loc, cutover_effect_proof_locator=stab_world.cut_proof,
            role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier,
            expected_clock_key_id=clk_key, require_healthy=False,
        )
        _expect((not checked.slo_ok) or (not checked.identity_ok), f"{name} marked disqualifying")
    wrong_role = _make_bucket_wide_clk(stab_world, 3, signer="cutover_executor", suffix="wr")
    _raises("role_key_ids", lambda: verify_stabilization_hour_bucket(
        store=stab_world.store, bucket_locator=wrong_role, cutover_effect_proof_locator=stab_world.cut_proof,
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    ))
    _raises("expected_clock_key_id: required", lambda: verify_stabilization_hour_bucket(
        store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof,
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier,
    ))
    _raises("must be distinct", lambda: verify_stabilization_hour_bucket(
        store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof,
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier,
        expected_clock_key_id=stab_world.roles["monitoring_verifier"],
    ))


def test_verify_stabilization_completion_pass_and_negatives(stab_world: SimpleNamespace) -> None:
    clk_key = stab_world.keys["clock"].key_id
    comp = verify_stabilization_period_completion(
        store=stab_world.store, completion_locator=stab_world.comp_loc,
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    )
    _expect(comp.bucket_count_verified == 336 and comp.role_keys_pinned, "336-hour completion PASS")
    comp_doc = stab_world.store.get_json_artifact(stab_world.comp_loc)
    swapped = list(comp_doc["bucket_locators"])
    swapped[4], swapped[5] = swapped[5], swapped[4]
    swapped_loc = _sign_put(stab_world.store, stab_world.keys, stab_world.reg_loc, {**comp_doc, "bucket_locators": swapped}, "stabilization_verifier")
    _raises("bucket_index", lambda: verify_stabilization_period_completion(
        store=stab_world.store, completion_locator=swapped_loc,
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    ))
    inc_res = _sign_put(stab_world.store, stab_world.keys, stab_world.reg_loc, {
        "$schema": "smart_ads/incident_rollback_result/v1",
        "incident_rollback_result_id": "inc-window-01",
        "migration_run_context_locator": stab_world.run_loc.to_dict(),
        "cutover_effect_proof_locator": stab_world.cut_proof.to_dict(),
        "cutover_execution_result_locator": stab_world.cut_loc.to_dict(),
        "cutover_execution_result_digest": stab_world.cut_loc.content_digest,
        "tripartite_cutover_digest": _SHA_B,
        "effective_cutover_at_utc": _CUTOVER_TS,
        "disqualifying_evidence_locators": [stab_world.buckets[1].to_dict()],
        "rollback_prestate_locator": _loc("smart_ads/rollback_prestate_record/v1", "p").to_dict(),
        "toggle_event_locator": _loc("smart_ads/rollback_toggle_event/v1", "t").to_dict(),
        "feature_flag_ack_locator": _loc("smart_ads/feature_flag_ack_record/v1", "a").to_dict(),
        "rollback_drain_locator": _loc("smart_ads/rollback_drain_record/v1", "d").to_dict(),
        "feature_flag_readback_locator": _loc("smart_ads/feature_flag_readback_record/v1", "r").to_dict(),
        "consumer_repository": CONSUMER_REPOSITORY,
        "consumer_commit_sha": _HEX40,
        "consumer_deployment_readback_locator": stab_world.rb_loc.to_dict(),
        "consumer_deployment_readback_digest": stab_world.rb_loc.content_digest,
        "consumer_feature_flag_contract_locator": stab_world.ff_loc.to_dict(),
        "ibvi_ads_delegation_contract_locator": stab_world.dg_loc.to_dict(),
        "flag_key": "smart_ads_live_read_enabled",
        "routing_target": CUTOVER_ROUTING_TARGET,
        "final_flag_enabled": False,
        "write_plane_and_ibvi_ads_preserved": True,
        "effective_legacy_path_transition_at_utc": "2026-12-02T12:00:00.000000Z",
        "completed_at_utc": "2026-12-02T12:00:01.000000Z",
        "clock_attestation_locator": stab_world.cut_core["pre_io_clock_attestation_locator"],
    }, "rollback_executor")
    _raises("incident rollback detected", lambda: verify_stabilization_period_completion(
        store=stab_world.store, completion_locator=stab_world.comp_loc,
        observed_incident_rollback_locators=(inc_res,),
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    ))
