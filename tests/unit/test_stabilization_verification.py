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
from smart_ads.application.stabilization_verification import (S16_STABILIZATION_ROLE_KEYS, verify_stabilization_hour_bucket, verify_stabilization_period_completion)
from smart_ads.contracts import (
    ADR_P1_DOMAIN_PREFIXES, CUTOVER_EXECUTION_RESULT_SCHEMA, CUTOVER_ROUTING_TARGET, ArtifactLocator, ClosedValidationError,
    CutoverTarget, P1Integrity, StabilizationHourBucket, StabilizationPeriodCompletionRecord, canonicalize_jcs,
    compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc,
)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.consumer import (TripartiteCanonicalSide, TripartiteConsumerSide, TripartiteGitArtifactRef, TripartiteLegacySide, TripartiteTarget)
from smart_ads.contracts.effects import (AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, sort_artifact_locators)
from smart_ads.contracts.gate4_cutover import (GATE4_MAXIMUM_AGE_SECONDS, GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS, GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS, GATE4_VALID_UNTIL_DERIVATION_RULE, Gate4FreshnessProfile, Gate4VerificationRecord, compute_gate4_valid_until_utc)
from smart_ads.contracts.jcs import p1_content_digest
from smart_ads.contracts.readiness_manifest import MANIFEST_PREREQUISITE_SLOTS, ManifestPrerequisiteSlot, MigrationManifest
from smart_ads.contracts.seam import SeamGitArtifactRef, WheelObjectLocator
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations
from tests.unit import test_rollback_verification as rbt
from tests.unit._s16_readiness_fixtures import put_deployment_config_slot, put_readiness_chain
from tools.governance import p1 as gov_p1

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_T_CUT_US = int((datetime.datetime(2026, 12, 1, 10, 15, 30, 123456, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1_000_000)
_CUTOVER_TS, _HEX40 = "2026-12-01T10:15:30.123456Z", "a" * 40
_SHA_B, _SHA_C = "sha256:" + "b" * 64, "sha256:" + "c" * 64
_SIGNERS = (
    *S16_STABILIZATION_ROLE_KEYS,
    "incident_rollback_authorizer", "deployment_verifier", "rollback_executor", "toggle_executor", "hermes_runtime",
    "routing_runtime", "rollback_verifier", "hermes_deployment_surface_verifier", "consumer_routing_verifier",
    "clock", "cap_auth",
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
    run_loc: ArtifactLocator, g4_loc: ArtifactLocator, ff_loc: ArtifactLocator, dg_loc: ArtifactLocator, rb_loc: ArtifactLocator,
    head_loc: ArtifactLocator, cert_loc: ArtifactLocator, res_clk: ArtifactLocator, pre_clk: ArtifactLocator, tri_digest: str,
) -> dict[str, Any]:
    return {
        "$schema": CUTOVER_EXECUTION_RESULT_SCHEMA, "cutover_result_id": "cut-res-s16", "migration_run_context_locator": run_loc.to_dict(),
        "gate4_verification_record_locator": g4_loc.to_dict(), "gate4_verification_record_digest": g4_loc.content_digest,
        "tripartite_cutover_digest": tri_digest, "tenant_ref": "tenant:ibvi", "binding_ref": "binding:main",
        "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": _HEX40, "consumer_feature_flag_contract_locator": ff_loc.to_dict(),
        "ibvi_ads_delegation_contract_locator": dg_loc.to_dict(), "consumer_deployment_readback_locator": rb_loc.to_dict(),
        "consumer_deployment_readback_digest": rb_loc.content_digest, "flag_key": "smart_ads_live_read_enabled", "routing_target": CUTOVER_ROUTING_TARGET,
        "live_certification_head_locator": head_loc.to_dict(), "live_certification_head_epoch": 3, "live_certification_head_digest": head_loc.content_digest,
        "certified_fingerprint_digest": _SHA_C, "reservation_clock_attestation_locator": res_clk.to_dict(),
        "reservation_observed_head_locator": head_loc.to_dict(), "reservation_observed_certificate_locator": cert_loc.to_dict(),
        "pre_io_clock_attestation_locator": pre_clk.to_dict(), "pre_io_observed_head_locator": head_loc.to_dict(),
        "pre_io_observed_certificate_locator": cert_loc.to_dict(), "effective_cutover_at_utc": _CUTOVER_TS, "cutover_status": "cutover_completed",
    }


def _put_manifest(
    store: InMemoryCellObjectStore, keys: Mapping[str, rbt._Key], reg_loc: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    slot_map: Mapping[str, ArtifactLocator], *, adp_ref: Any = None, flg_ref: Any = None,
) -> tuple[ArtifactLocator, str, str]:
    gap, sc = _loc("smart_ads/git_artifact_provenance/v1", "gap"), _loc("smart_ads/legacy_seam_contract/v1", "sc")
    leg = TripartiteLegacySide("mbras-tech/mbras-campaigns", _HEX40, refs["seam"], SeamGitArtifactRef("seam/s.py", "a" * 40, _SHA_B, gap), sc, sc.content_digest)
    can = TripartiteCanonicalSide("aiconnai/smart-ads", _HEX40, WheelObjectLocator(_SHA_C, 128), _SHA_C, _loc("smart_ads/wheel_build_provenance/v1", "wb"))
    adp = adp_ref or TripartiteGitArtifactRef("adapters/smart_ads.py", "a" * 40, _SHA_B, gap)
    flg = flg_ref or TripartiteGitArtifactRef("flags/smart_ads.py", "b" * 40, _SHA_C, gap)
    con = TripartiteConsumerSide(CONSUMER_REPOSITORY, _HEX40, adp, flg, refs["ff"], refs["dg"], _SHA_C)
    tri = TripartiteTarget(leg, can, con)
    slots = tuple(ManifestPrerequisiteSlot(name, slot_map.get(name, _loc(schema, name))) for name, schema in MANIFEST_PREREQUISITE_SLOTS)
    man = MigrationManifest(refs["run"], _iso_us(_T_CUT_US - 60_000_000, secs=True), refs["head"], tri, slots)
    man_loc = _sign_put(store, keys, reg_loc, man.to_dict(), "readiness_builder")
    return man_loc, p1_content_digest(store.get_json_artifact(man_loc)), tri.tripartite_digest


def _make_g4_record(
    store: InMemoryCellObjectStore, keys: Mapping[str, rbt._Key], reg_loc: ArtifactLocator, refs: dict[str, ArtifactLocator], cert_until: str, *,
    prof_until_s: int = 300, cert_doc_until: str | None = None, cert_issued_off_s: int = -120, cert_fp: str = _SHA_C, head_alt_cert: bool = False,
    missing_transition: bool = False, trn_null_7b: bool = False, trn_alt_g3: bool = False, adp_ref: Any = None, flg_ref: Any = None,
    att_nonce: str = "nonce-att-s16", skip_mvr: bool = False, dep_release_id: str = "rel-s16-01",
) -> tuple[ArtifactLocator, str, str, str]:
    g4_ts, prev_head = _T_CUT_US - 30_000_000, _loc("smart_ads/live_certification_head/v1", "prev")
    g4_clk, g4_until = _make_clk(store, keys, reg_loc, "g4-clk", g4_ts), compute_gate4_valid_until_utc(_iso_us(g4_ts), cert_until)
    c7b, g3, ce, re_ = _loc("smart_ads/certification_7b_record/v1", "c7b"), _loc("smart_ads/gate3_selection_receipt/v1", "g3"), _loc("smart_ads/effect_proof/v1", "ce"), _loc("smart_ads/effect_proof/v1", "re")
    sign_fn = lambda d, r: _sign_put(store, keys, reg_loc, d, r)
    _, dep_proof = put_deployment_config_slot(sign_fn, refs, _T_CUT_US, commit_sha=_HEX40, release_id=dep_release_id)
    trn_doc = {
        "$schema": "smart_ads/live_certification_transition/v1", "migration_run_context_locator": refs["run"].to_dict(), "transition_kind": "recertification",
        "certification_7b_locator": None if trn_null_7b else c7b.to_dict(), "gate3_selection_locator": (_loc("smart_ads/gate3_selection_receipt/v1", "alt-g3") if trn_alt_g3 else g3).to_dict(),
        "candidate_effect_proof_locator": ce.to_dict(), "reference_effect_proof_locator": re_.to_dict(),
        "certified_fingerprint_digest": cert_fp, "previous_head_locator": prev_head.to_dict(), "finalized_at_utc": _iso_us(_T_CUT_US - 130_000_000, secs=True),
    }
    trn_loc = ArtifactLocator.for_canonical_bytes(trn_doc["$schema"], canonicalize_jcs(trn_doc)) if missing_transition else sign_fn(trn_doc, "certification_transition_authority")
    refs["prof"] = sign_fn({
        "$schema": Gate4FreshnessProfile.SCHEMA, "profile_id": "g4-prof-s16", "policy_owner": "principal:g4-policy", "maximum_age_seconds": GATE4_MAXIMUM_AGE_SECONDS,
        "maximum_clock_uncertainty_ms": GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS, "maximum_cutover_dispatch_deadline_seconds": GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS,
        "valid_until_derivation_rule": GATE4_VALID_UNTIL_DERIVATION_RULE, "issued_at_utc": _iso_us(_T_CUT_US - 60_000_000, secs=True),
        "valid_until_utc": _iso_us(_T_CUT_US + prof_until_s * 1_000_000, secs=True)}, "gate4_policy_owner")
    refs["cert"] = sign_fn({
        "$schema": "smart_ads/live_certification_certificate/v1", "migration_run_context_locator": refs["run"].to_dict(), "certified_fingerprint_digest": cert_fp,
        "transition_locator": trn_loc.to_dict(), "issued_at_utc": _iso_us(_T_CUT_US + cert_issued_off_s * 1_000_000, secs=True), "valid_until_utc": cert_doc_until or cert_until}, "certification_transition_authority")
    refs["head"] = sign_fn({
        "$schema": "smart_ads/live_certification_head/v1", "migration_run_context_locator": refs["run"].to_dict(), "head_epoch": 3, "transition_locator": trn_loc.to_dict(),
        "certificate_locator": (_loc("smart_ads/live_certification_certificate/v1", "other-cert") if head_alt_cert else refs["cert"]).to_dict(),
        "certified_fingerprint_digest": cert_fp, "previous_head_locator": prev_head.to_dict(), "published_at_utc": _iso_us(_T_CUT_US - 110_000_000, secs=True)}, "certification_head_service")
    slot_map = {"certification_7b": c7b, "gate3_selection": g3, "candidate_live_call_7b_effect_proof": ce, "reference_live_call_7b_effect_proof": re_,
                "live_certification_transition": trn_loc, "live_certification_certificate": refs["cert"], "deployment_config_effect_proof": dep_proof}
    refs["man"], man_digest, tri_digest = _put_manifest(store, keys, reg_loc, refs, slot_map, adp_ref=adp_ref, flg_ref=flg_ref)
    graph_digest = put_readiness_chain(sign_fn, lambda t, u: _make_clk(store, keys, reg_loc, t, u), refs, man_digest, tri_digest, _T_CUT_US, att_nonce=att_nonce, skip_mvr=skip_mvr)
    inputs = sort_artifact_locators(tuple(refs[k] for k in ("run", "man", "mvr", "pay", "att", "rep", "head", "cert", "seam", "prof")), field_name="resolved_inputs")
    doc = {
        "$schema": Gate4VerificationRecord.SCHEMA, "verification_id": "g4-s16-01", "migration_run_context_locator": refs["run"].to_dict(),
        "manifest_locator": refs["man"].to_dict(), "manifest_digest": man_digest, "manifest_validation_record_locator": refs["mvr"].to_dict(),
        "manifest_validation_record_digest": refs["mvr"].content_digest, "readiness_attestation_payload_locator": refs["pay"].to_dict(),
        "readiness_attestation_locator": refs["att"].to_dict(), "readiness_attestation_effect_proof_locator": refs["rep"].to_dict(),
        "live_certification_head_locator": refs["head"].to_dict(), "live_certification_head_epoch": 3, "live_certification_head_digest": refs["head"].content_digest,
        "live_certification_certificate_locator": refs["cert"].to_dict(), "certified_fingerprint_digest": _SHA_C, "legacy_seam_release_locator": refs["seam"].to_dict(),
        "resolved_input_locator_set": [i.to_dict() for i in inputs], "resolved_graph_digest": graph_digest, "tripartite_equality_digest": tri_digest,
        "effect_proof_set_digest": _SHA_C, "verifier_build_digest": _SHA_C, "verifier_profile_digest": _SHA_C, "gate4_freshness_profile_locator": refs["prof"].to_dict(),
        "gate4_freshness_profile_digest": refs["prof"].content_digest, "clock_attestation_locator": g4_clk.to_dict(), "verified_at_utc": _iso_us(g4_ts), "valid_until_utc": g4_until, "verification_status": "PASS"}
    return sign_fn(doc, "gate4_verifier"), g4_until, man_digest, tri_digest


def _make_cutover_base(
    keys: Mapping[str, rbt._Key], *, prof_until_s: int = 300, cert_doc_until: str | None = None, cert_issued_off_s: int = -120,
    cert_fp: str = _SHA_C, head_alt_cert: bool = False, missing_transition: bool = False, trn_null_7b: bool = False, trn_alt_g3: bool = False,
    att_nonce: str = "nonce-att-s16", skip_mvr: bool = False, dep_release_id: str = "rel-s16-01", build_ff: Callable[..., tuple[ArtifactLocator, Any, Any]] | None = None,
) -> SimpleNamespace:
    store = InMemoryCellObjectStore()
    reg_loc = store.put_json_artifact("smart_ads/key_authorization_registry/v1", {"$schema": "smart_ads/key_authorization_registry/v1", "keys": [k.key_id for k in keys.values()]})
    verifier = rbt._Ed25519Verifier(keys)
    refs = {"run": _loc("smart_ads/migration_run_context/v1", "run"), "ff": _loc("smart_ads/consumer_feature_flag_contract/v1", "ff"),
            "dg": _loc("smart_ads/ibvi_ads_delegation_contract/v1", "dg"), "rb": _loc("smart_ads/consumer_deployment_readback/v1", "rb"), "seam": _loc("smart_ads/legacy_seam_release/v1", "seam")}
    adp_ref, flg_ref = None, None
    if build_ff is not None:
        refs["ff"], adp_ref, flg_ref = build_ff(store, keys, reg_loc, refs)
    cert_until = _iso_us(_T_CUT_US + 600_000_000, secs=True)
    g4_loc, g4_until, man_digest, tri_digest = _make_g4_record(
        store, keys, reg_loc, refs, cert_until, prof_until_s=prof_until_s, cert_doc_until=cert_doc_until, cert_issued_off_s=cert_issued_off_s,
        cert_fp=cert_fp, head_alt_cert=head_alt_cert, missing_transition=missing_transition, trn_null_7b=trn_null_7b, trn_alt_g3=trn_alt_g3,
        adp_ref=adp_ref, flg_ref=flg_ref, att_nonce=att_nonce, skip_mvr=skip_mvr, dep_release_id=dep_release_id)
    res_clk, pre_clk = _make_clk(store, keys, reg_loc, "cut-res", _T_CUT_US - 10_000_000), _make_clk(store, keys, reg_loc, "cut-pre", _T_CUT_US)
    cut_core = _cutover_core_dict(refs["run"], g4_loc, refs["ff"], refs["dg"], refs["rb"], refs["head"], refs["cert"], res_clk, pre_clk, tri_digest)
    cut_loc = _sign_put(store, keys, reg_loc, cut_core, "cutover_executor")
    return SimpleNamespace(
        store=store, keys=keys, verifier=verifier, reg_loc=reg_loc, run_loc=refs["run"], ff_loc=refs["ff"], dg_loc=refs["dg"], dep_loc=refs["dep"],
        rb_loc=refs["rb"], head_loc=refs["head"], cert_loc=refs["cert"], man_loc=refs["man"], mvr_loc=refs["mvr"], att_loc=refs["att"], rep_loc=refs["rep"],
        seam_loc=refs["seam"], g4_loc=g4_loc, g4_until=g4_until, cert_until=cert_until, cut_loc=cut_loc, cut_core=cut_core,
        man_digest=man_digest, tri_digest=tri_digest, _adp_ref=adp_ref, _flg_ref=flg_ref)


def _cutover_subject(w: SimpleNamespace) -> dict[str, Any]:
    return CutoverTarget(
        "cutover_target", w.run_loc, w.man_loc, w.man_digest, w.mvr_loc, w.mvr_loc.content_digest, w.att_loc, w.att_loc.content_digest,
        w.rep_loc, w.rep_loc.content_digest, w.g4_loc, w.g4_loc.content_digest, w.g4_until, w.seam_loc, w.seam_loc.content_digest,
        w.tri_digest, "tenant:ibvi", "binding:main", CONSUMER_REPOSITORY, _HEX40, w.ff_loc, w.dg_loc, w.rb_loc, w.rb_loc.content_digest,
        "smart_ads_live_read_enabled", CUTOVER_ROUTING_TARGET, w.head_loc, 3, w.head_loc.content_digest, _SHA_C, w.cert_loc, w.cert_until,
    ).to_dict()


def _add_cutover_effect(w: SimpleNamespace, *, preds: tuple[ArtifactLocator, ...] | None = None, verified_delta_us: int = -2_000_000) -> ArtifactLocator:
    subj = _cutover_subject(w)
    t = tuple(_iso_us(_T_CUT_US - delta) for delta in (20_000_000, -270_000_000, 10_000_000, 0, -1_000_000, verified_delta_us))
    default_preds = sort_artifact_locators((w.man_loc, w.mvr_loc, w.att_loc, w.rep_loc, w.g4_loc, w.seam_loc), field_name="preds")
    base = {"migration_run_context_locator": w.run_loc.to_dict(), "action": "cutover_execution", "dag_slot": "cutover_effect_proof"}
    auth = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:cut-s16", "subject": subj, "parameters_digest": _SHA_C,
        "predecessor_locators": [p.to_dict() for p in (default_preds if preds is None else preds)],
        "approving_principal_ref": "principal:cut-01", "single_use_nonce": "nonce-cut-s16", "issued_at_utc": t[0], "valid_until_utc": t[1],
    }, "cutover_authorizer")
    resv = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationReservationRecord.SCHEMA, **base, "reservation_id": "resv:cut-s16",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "subject": subj,
        "single_use_nonce": "nonce-cut-s16", "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": t[2],
    }, "reservation_service")
    exe = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": ExecutionReceipt.SCHEMA, **base, "execution_id": "exec:cut-s16", "authorization_locator": auth.to_dict(),
        "reservation_locator": resv.to_dict(), "subject": subj, "single_use_nonce": "nonce-cut-s16", "execution_status": "succeeded",
        "action_result_locator": w.cut_loc.to_dict(), "executed_at_utc": t[3],
    }, "cutover_executor")
    cons = _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:cut-s16",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(),
        "execution_locator": exe.to_dict(), "single_use_nonce": "nonce-cut-s16", "consumption_status": "consumed", "consumed_at_utc": t[4],
    }, "consumption_ledger")
    return _sign_put(w.store, w.keys, w.reg_loc, {
        "$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:cut-s16", "authorization_locator": auth.to_dict(),
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
        "action_result_locator": w.cut_loc.to_dict(), "verified_at_utc": t[5],
    }, "readiness_builder")


@pytest.fixture(scope="module")
def stab_world(s16_keys: dict[str, rbt._Key]) -> SimpleNamespace:
    w = _make_cutover_base(s16_keys)
    w.cut_proof = _add_cutover_effect(w)
    buckets = [_make_bucket_wide_clk(w, i) for i in range(336)]
    end = compute_stabilization_coverage_end_utc(_CUTOVER_TS)
    end_us = _T_CUT_US + 336 * 3_600_000_000
    comp_clk = _make_clk(w.store, s16_keys, w.reg_loc, "comp", end_us)
    comp_core = {
        "$schema": StabilizationPeriodCompletionRecord.SCHEMA, "completion_id": "comp-s16-01",
        "migration_run_context_locator": w.run_loc.to_dict(), "cutover_effect_proof_locator": w.cut_proof.to_dict(),
        "cutover_execution_result_locator": w.cut_loc.to_dict(), "cutover_execution_result_digest": w.cut_loc.content_digest,
        "tripartite_cutover_digest": w.tri_digest, "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(),
        "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(), "flag_key": "smart_ads_live_read_enabled",
        "routing_target": CUTOVER_ROUTING_TARGET, "effective_cutover_at_utc": _CUTOVER_TS,
        "coverage_start_at_utc": _CUTOVER_TS, "coverage_end_at_utc": end,
        "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": 336, "gap_count": 0,
        "completed_at_utc": end, "clock_attestation_locator": comp_clk.to_dict(),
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
    end_us, mid = start_us + 3_600_000_000, _iso_us(start_us + 1_000)
    clk_start, clk_end = _make_clk(w.store, w.keys, w.reg_loc, f"bs-{idx}-{suffix}", start_us), _make_clk(w.store, w.keys, w.reg_loc, f"be-{idx}-{suffix}", end_us)
    slo = bool(healthy and obs_flag and gw > 0 and err * 100_000 < gw)
    core = {
        "$schema": StabilizationHourBucket.SCHEMA, "bucket_id": f"stab-{idx:03d}-{suffix}",
        "migration_run_context_locator": w.run_loc.to_dict(), "cutover_execution_result_locator": w.cut_loc.to_dict(),
        "cutover_execution_result_digest": w.cut_loc.content_digest, "tripartite_cutover_digest": w.tri_digest,
        "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "routing_target": route, "effective_cutover_at_utc": _CUTOVER_TS,
        "bucket_index": idx, "bucket_start_at_utc": start, "bucket_end_at_utc": end,
        "gateway_query_count": gw, "error_count": err, "slo_max_error_rate_ppm": 10,
        "expected_baseline_query_count": 90_000, "baseline_source_ref": "baseline:hourly", "telemetry_source_ref": "telemetry:prom",
        "flag_routing_evidence": [
            {"source_ref": "src:conductor", "observed_flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": obs_flag,
             "observed_routing_target": route, "observed_at_utc": start, "clock_attestation_locator": clk_start.to_dict()},
            {"source_ref": "src:hermes", "observed_flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": True,
             "observed_routing_target": route, "observed_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        ],
        "monitor_heartbeat": {"monitor_ref": "mon:health", "healthy": healthy, "status_code": "healthy" if healthy else "unhealthy",
                              "heartbeat_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        "slo_met": slo, "evaluated_at_utc": end, "clock_attestation_locator": clk_end.to_dict(),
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
        observed_incident_rollback_locators=(),
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    )
    _expect(comp.bucket_count_verified == 336 and comp.role_keys_pinned, "336-hour completion PASS")
    comp_doc = stab_world.store.get_json_artifact(stab_world.comp_loc)
    swapped = list(comp_doc["bucket_locators"])
    swapped[4], swapped[5] = swapped[5], swapped[4]
    swapped_loc = _sign_put(stab_world.store, stab_world.keys, stab_world.reg_loc, {**comp_doc, "bucket_locators": swapped}, "stabilization_verifier")
    _raises("bucket_index", lambda: verify_stabilization_period_completion(
        store=stab_world.store, completion_locator=swapped_loc, observed_incident_rollback_locators=(),
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    ))
    s_win = _clone_store(stab_world.store)
    inc_res = _inc_stub(stab_world, s_win, "2026-12-02T12:00:00.000000Z", "2026-12-02T12:00:01.000000Z", "w01")
    _raises("incident rollback detected", lambda: verify_stabilization_period_completion(
        store=s_win, completion_locator=stab_world.comp_loc,
        observed_incident_rollback_locators=(inc_res,),
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    ))


def _clone_store(src: InMemoryCellObjectStore) -> InMemoryCellObjectStore:
    dst = InMemoryCellObjectStore()
    dst._blobs.update(src._blobs)
    return dst


def _inc_stub(stab_world: SimpleNamespace, store: InMemoryCellObjectStore, trans_utc: str, comp_utc: str, tag: str) -> ArtifactLocator:
    clk = _make_clk(store, stab_world.keys, stab_world.reg_loc, f"stub-{tag}", _T_CUT_US + 337 * 3_600_000_000)
    return _sign_put(store, stab_world.keys, stab_world.reg_loc, {
        "$schema": "smart_ads/incident_rollback_result/v1", "incident_rollback_result_id": f"inc-{tag}",
        "migration_run_context_locator": stab_world.run_loc.to_dict(), "cutover_effect_proof_locator": stab_world.cut_proof.to_dict(),
        "cutover_execution_result_locator": stab_world.cut_loc.to_dict(), "cutover_execution_result_digest": stab_world.cut_loc.content_digest,
        "tripartite_cutover_digest": stab_world.tri_digest, "effective_cutover_at_utc": _CUTOVER_TS,
        "disqualifying_evidence_locators": [stab_world.buckets[1].to_dict()],
        "rollback_prestate_locator": _loc("smart_ads/rollback_prestate_record/v1", "p").to_dict(),
        "toggle_event_locator": _loc("smart_ads/rollback_toggle_event/v1", "t").to_dict(),
        "feature_flag_ack_locator": _loc("smart_ads/feature_flag_ack_record/v1", "a").to_dict(),
        "rollback_drain_locator": _loc("smart_ads/rollback_drain_record/v1", "d").to_dict(),
        "feature_flag_readback_locator": _loc("smart_ads/feature_flag_readback_record/v1", "r").to_dict(),
        "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": _HEX40,
        "consumer_deployment_readback_locator": stab_world.rb_loc.to_dict(), "consumer_deployment_readback_digest": stab_world.rb_loc.content_digest,
        "consumer_feature_flag_contract_locator": stab_world.ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": stab_world.dg_loc.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "routing_target": CUTOVER_ROUTING_TARGET, "final_flag_enabled": False,
        "write_plane_and_ibvi_ads_preserved": True, "effective_legacy_path_transition_at_utc": trans_utc,
        "completed_at_utc": comp_utc, "clock_attestation_locator": clk.to_dict(),
    }, "rollback_executor")


def test_completion_window_half_open_and_post_window_rollback(stab_world: SimpleNamespace) -> None:
    clk_key, end_us = stab_world.keys["clock"].key_id, _T_CUT_US + 336 * 3_600_000_000
    at_end_us, after_end_us, inside_end_us = ((end_us + 999) // 1000) * 1000, ((end_us // 1000) + 3_600_000) * 1000, (end_us // 1000) * 1000
    s_post = _clone_store(stab_world.store)
    at_end = _inc_stub(stab_world, s_post, _iso_us(at_end_us), _iso_us(after_end_us), "at-end")
    after_end = _inc_stub(stab_world, s_post, _iso_us(after_end_us), _iso_us(after_end_us + 1_000_000), "after-end")
    ok = verify_stabilization_period_completion(store=s_post, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(at_end, after_end),
                                              role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key)
    _expect(ok.bucket_count_verified == 336, "post-window incident rollbacks do not invalidate completed window")
    s_in = _clone_store(stab_world.store)
    inside_end = _inc_stub(stab_world, s_in, _iso_us(inside_end_us), _iso_us(after_end_us), "inside-end")
    for obs, frag in (((inside_end,), "incident rollback detected"), ((), "incident rollback detected in store")):
        _raises(frag, lambda o=obs: verify_stabilization_period_completion(
            store=s_in, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=o,
            role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key))
    other_reg = s_post.put_json_artifact("smart_ads/key_authorization_registry/v1", {
        "$schema": "smart_ads/key_authorization_registry/v1", "keys": [k.key_id for k in stab_world.keys.values()], "epoch": 2})
    other_run, after_doc = _loc("smart_ads/migration_run_context/v1", "other-run"), s_post.get_json_artifact(after_end)
    _sign_put(s_post, stab_world.keys, other_reg, {**after_doc, "migration_run_context_locator": other_run.to_dict()}, "rollback_executor")
    _sign_put(s_post, stab_world.keys, other_reg, {**after_doc, "incident_rollback_result_id": "inc-same-run-after-new-reg"}, "rollback_executor")

    class _PinVer:
        def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any) -> None:
            if envelope["integrity"]["key_registry_snapshot_locator"]["content_digest"] != stab_world.reg_loc.content_digest:
                raise ClosedValidationError("pinned registry mismatch")
            stab_world.verifier.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)

    ok_cross = verify_stabilization_period_completion(store=s_post, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(),
                                                    role_key_ids=stab_world.roles, signature_verifier=_PinVer(), expected_clock_key_id=clk_key)
    _expect(ok_cross.bucket_count_verified == 336, "cross-run and same-run post-window incidents under other registry ignored")
    s_in_new_reg = _clone_store(stab_world.store)
    _sign_put(s_in_new_reg, stab_world.keys, other_reg, {**s_in.get_json_artifact(inside_end), "incident_rollback_result_id": "inc-in-new-reg"}, "rollback_executor")
    _raises("pinned registry mismatch", lambda: verify_stabilization_period_completion(
        store=s_in_new_reg, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(),
        role_key_ids=stab_world.roles, signature_verifier=_PinVer(), expected_clock_key_id=clk_key))
    s_bad_chron = _clone_store(stab_world.store)
    _sign_put(s_bad_chron, stab_world.keys, stab_world.reg_loc, {
        **after_doc, "incident_rollback_result_id": "inc-bad-chron", "completed_at_utc": _iso_us(after_end_us - 60_000_000),
    }, "rollback_executor")
    _raises("must not precede", lambda: verify_stabilization_period_completion(
        store=s_bad_chron, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(),
        role_key_ids=stab_world.roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key))
    s_post.put_bytes(Path(sv.__file__).read_bytes())
    s_post.put_bytes(b'{not-json "$schema":"smart_ads/incident_rollback_result/v1"}')
    s_post.put_bytes(b'{"$schema":"smart_ads/incident_rollback_result/v1"}')
    ok_raw = verify_stabilization_period_completion(store=s_post, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(),
                                                  role_key_ids=stab_world.roles, signature_verifier=_PinVer(), expected_clock_key_id=clk_key)
    _expect(ok_raw.bucket_count_verified == 336, "non-JSON and headerless raw JSON objects ignored")


def test_s16_cutover_chain_and_previous_clock_negatives(
    s16_keys: dict[str, rbt._Key], stab_world: SimpleNamespace,
) -> None:
    clk_key, roles = s16_keys["clock"].key_id, stab_world.roles
    for label, setup in (
        ("predecessor_locators", lambda: (w := _make_cutover_base(s16_keys), _add_cutover_effect(w, preds=()))),
        ("verified_at_utc", lambda: (w := _make_cutover_base(s16_keys), _add_cutover_effect(w, verified_delta_us=-7_200_000_000))),
        ("exceeds profile", lambda: (w := _make_cutover_base(s16_keys, prof_until_s=-5), _add_cutover_effect(w))),
        ("cert_valid_until_utc", lambda: (w := _make_cutover_base(s16_keys, cert_doc_until=_iso_us(_T_CUT_US + 599_000_000, secs=True)), _add_cutover_effect(w))),
        ("outside certificate validity window", lambda: (w := _make_cutover_base(s16_keys, cert_issued_off_s=30), _add_cutover_effect(w))),
        ("certified_fingerprint_digest", lambda: (w := _make_cutover_base(s16_keys, cert_fp=_SHA_B), _add_cutover_effect(w))),
        ("head.certificate_locator", lambda: (w := _make_cutover_base(s16_keys, head_alt_cert=True), _add_cutover_effect(w))),
        ("missing", lambda: (w := _make_cutover_base(s16_keys, missing_transition=True), _add_cutover_effect(w))),
        ("expected JSON object mapping", lambda: (w := _make_cutover_base(s16_keys, trn_null_7b=True), _add_cutover_effect(w))),
        ("gate3_selection_locator", lambda: (w := _make_cutover_base(s16_keys, trn_alt_g3=True), _add_cutover_effect(w))),
        ("single_use_nonce", lambda: (w := _make_cutover_base(s16_keys, att_nonce="nonce-cut-s16"), _add_cutover_effect(w))),
        ("missing", lambda: (w := _make_cutover_base(s16_keys, skip_mvr=True), _add_cutover_effect(w))),
    ):
        w, proof = setup()
        _raises(label, lambda w_=w, p_=proof: verify_stabilization_hour_bucket(
            store=w_.store, bucket_locator=_make_bucket_wide_clk(w_, 0, suffix="neg"), cutover_effect_proof_locator=p_,
            role_key_ids=roles, signature_verifier=w_.verifier, expected_clock_key_id=clk_key,
        ))
    bad_head_w = _make_cutover_base(s16_keys)
    bad_head_w.cut_core["reservation_observed_head_locator"] = _loc("smart_ads/live_certification_head/v1", "alt-head").to_dict()
    bad_head_w.cut_loc = _sign_put(bad_head_w.store, s16_keys, bad_head_w.reg_loc, bad_head_w.cut_core, "cutover_executor")
    bad_head_proof = _add_cutover_effect(bad_head_w)
    _raises("observed_head", lambda: verify_stabilization_hour_bucket(
        store=bad_head_w.store, bucket_locator=_make_bucket_wide_clk(bad_head_w, 0, suffix="bh"),
        cutover_effect_proof_locator=bad_head_proof, role_key_ids=roles, signature_verifier=bad_head_w.verifier, expected_clock_key_id=clk_key,
    ))
    ts_cur, ts_prev = _T_CUT_US + 400 * 3_600_000_000, _T_CUT_US + 399 * 3_600_000_000
    cur_clk = ClockAttestation.from_dict(stab_world.store.get_json_artifact(_make_clk(stab_world.store, s16_keys, stab_world.reg_loc, "oc", ts_cur)), require_signed=True)
    bad_prev_loc = _sign_put(stab_world.store, s16_keys, stab_world.reg_loc, ClockAttestation(
        "clock:op", _iso_us(ts_prev), 10, _iso_us(ts_prev - 60_000_000, secs=True), _iso_us(ts_prev + 120_000_000, secs=True), 600,
    ).to_dict(), "monitoring_verifier")
    bad_prev = ClockAttestation.from_dict(stab_world.store.get_json_artifact(bad_prev_loc), require_signed=True)
    _raises("previous_clock.integrity.key_id", lambda: verify_stabilization_hour_bucket(
        store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof,
        clock=cur_clk, previous_clock=bad_prev, role_key_ids=roles, signature_verifier=stab_world.verifier, expected_clock_key_id=clk_key,
    ))


def test_cutover_rejects_pre_io_before_reservation_within_overlapping_clocks(s16_keys: dict[str, rbt._Key]) -> None:
    w, t = _make_cutover_base(s16_keys), _T_CUT_US
    res_clk, pre_clk = _make_clk(w.store, s16_keys, w.reg_loc, "ov-r", t), _make_clk(w.store, s16_keys, w.reg_loc, "ov-p", t)
    w.cut_core = {**w.cut_core, "reservation_clock_attestation_locator": res_clk.to_dict(),
                  "pre_io_clock_attestation_locator": pre_clk.to_dict(), "effective_cutover_at_utc": _iso_us(t - 8_000)}
    w.cut_loc = _sign_put(w.store, s16_keys, w.reg_loc, w.cut_core, "cutover_executor")
    subj = _cutover_subject(w)
    preds = sort_artifact_locators((w.man_loc, w.mvr_loc, w.att_loc, w.rep_loc, w.g4_loc, w.seam_loc), field_name="preds")
    base = {"migration_run_context_locator": w.run_loc.to_dict(), "action": "cutover_execution", "dag_slot": "cutover_effect_proof"}
    auth = _sign_put(w.store, s16_keys, w.reg_loc, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:ov", "subject": subj, "parameters_digest": _SHA_C,
        "predecessor_locators": [p.to_dict() for p in preds], "approving_principal_ref": "principal:cut-01",
        "single_use_nonce": "nonce-ov", "issued_at_utc": _iso_us(t), "valid_until_utc": _iso_us(t + 270_000_000),
    }, "cutover_authorizer")
    link = {"authorization_locator": auth.to_dict(), "single_use_nonce": "nonce-ov", "subject": subj}
    resv = _sign_put(w.store, s16_keys, w.reg_loc, {
        "$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "reservation_id": "resv:ov",
        "authorization_receipt_digest": auth.content_digest, "reservation_status": "consumed",
        "in_doubt_reason": None, "reserved_at_utc": _iso_us(t + 8_000),
    }, "reservation_service")
    exe = _sign_put(w.store, s16_keys, w.reg_loc, {
        "$schema": ExecutionReceipt.SCHEMA, **base, **link, "execution_id": "exec:ov", "reservation_locator": resv.to_dict(),
        "execution_status": "succeeded", "action_result_locator": w.cut_loc.to_dict(), "executed_at_utc": _iso_us(t + 20_000),
    }, "cutover_executor")
    cons = _sign_put(w.store, s16_keys, w.reg_loc, {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:ov", "authorization_locator": auth.to_dict(),
        "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(),
        "single_use_nonce": "nonce-ov", "consumption_status": "consumed", "consumed_at_utc": _iso_us(t + 25_000),
    }, "consumption_ledger")
    proof = _sign_put(w.store, s16_keys, w.reg_loc, {
        "$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:ov", "authorization_locator": auth.to_dict(),
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
        "action_result_locator": w.cut_loc.to_dict(), "verified_at_utc": _iso_us(t + 30_000),
    }, "readiness_builder")
    ctx = sv.make_s16_check_context(store=w.store, signature_verifier=w.verifier, require_signed=True, allow_unpinned=False,
                                   role_key_ids={r: s16_keys[r].key_id for r in S16_STABILIZATION_ROLE_KEYS},
                                   expected_clock_key_id=s16_keys["clock"].key_id, required_roles=S16_STABILIZATION_ROLE_KEYS)
    _raises("reservation.reserved_at_utc later than effective_cutover_at_utc",
            lambda: sv.verify_s16_cutover_chain(ctx, proof, w.cut_loc, label="ov"))
