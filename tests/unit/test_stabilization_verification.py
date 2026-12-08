"""Unit tests for post-cutover 336-hour stabilization verifiers over real Ed25519 keys (S16 Wave 2A)."""
from __future__ import annotations

from collections.abc import Callable, Mapping
import copy
from dataclasses import replace
import datetime
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

import smart_ads.application as app_pkg
from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore, InMemoryCellObjectStore
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.application import stabilization_verification as sv
from smart_ads.application.readiness_manifest_slots import S15CheckContext
from smart_ads.application.stabilization_verification import S16_STABILIZATION_ROLE_KEYS, verify_stabilization_hour_bucket, verify_stabilization_period_completion
from smart_ads.contracts import (
    ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, ClosedValidationError, ConsumerDeploymentReadback, CutoverExecutionResult,
    P1Integrity, StabilizationHourBucket, StabilizationPeriodCompletionRecord, canonicalize_jcs,
    compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc,
)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, sort_artifact_locators
from smart_ads.contracts.consumer import TripartiteTarget
from smart_ads.contracts.incident_rollback import IncidentRollbackReceipt
from smart_ads.contracts.jcs import jcs_sha256, p1_content_digest
from smart_ads.contracts.readiness_manifest import MigrationManifest, compute_resolved_graph_digest
from smart_ads.contracts.shadow_proof_set import LIVE_CERTIFICATION_CERTIFICATE_SCHEMA
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.contract.test_packaging_boundary import scan_pure_layer_ast_violations
from tests.governance import _s14_cli_fixtures as s14
from tests.governance._pr45_fixtures import _resolve_p1_prefix
from tests.unit import test_rollback_verification as rbt
from tests.unit._s16_readiness_fixtures import (
    S16_ALL_SIGNER_NAMES, _strip, build_s16_registry_entries, clone_alt_cutover_stub, make_completion_retention_head,
    make_inc_events_stub, mutate_consumer_adapter, mutate_feature_flag_bytes, put_inc_auth_stub, rewire_cut_effect,
    rewire_dep_slot, rewire_from_manifest, s16_inc_pins, s16_pins, s16_ret_pins, seed_s15_cutover_world,
)
from tools.governance import p1 as gov_p1

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_T_CUT_US = (s14.T0 + 100_000) * 1000
_CUTOVER_TS, _HEX40, _FLAG_KEY = "2026-12-01T12:01:40.000000Z", "7" * 40, "ibvi_ads.smart_ads_read_v1"
_SHA_B, _SHA_C = "sha256:" + "b" * 64, "sha256:" + "c" * 64
class _S16UnitVerifier:
    """Real Ed25519 P1 verifier supporting anchor-signed `entries` registries with signature caching."""
    def __init__(self, keys: Mapping[str, rbt._Key], anchor_key: rbt._Key, cache: set[tuple[str, str, str, str, str]] | None = None) -> None:
        self._raw, self._anchor_id, self._anchor_raw32 = {k.key_id: k.raw32 for k in keys.values()}, anchor_key.key_id, anchor_key.raw32
        self._cache: set[tuple[str, str, str, str, str]] = set() if cache is None else cache
        self._rkids: dict[tuple[ArtifactLocator, bytes], set[str]] = {}
    def _verify_sig(self, env: dict[str, Any], domain: str, raw32: bytes, integ: P1Integrity, reg_dig: str) -> None:
        ckey = (domain, p1_content_digest(env), integ.key_id, integ.signature_base64 or "", reg_dig)
        if ckey in self._cache: return
        try: gov_p1.verify_envelope(copy.deepcopy(env), domain, raw32)
        except (KeyError, ValueError) as exc: raise ClosedValidationError(f"verifier: {exc!r}") from None
        self._cache.add(ckey)
    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any) -> None:
        integ, env_dict = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True), dict(envelope)
        if str(envelope["$schema"]) == "smart_ads/key_authorization_registry/v1":
            if integ.key_id != self._anchor_id or integ.key_registry_snapshot_locator is not None: raise ClosedValidationError("verifier: invalid root registry anchor")
            self._verify_sig(env_dict, domain_prefix, self._anchor_raw32, integ, "anchor"); return
        if (rloc := integ.key_registry_snapshot_locator) is None: raise ClosedValidationError("verifier: key_registry_snapshot_locator required")
        rk = (rloc, store.get_bytes(rloc.object_ref))
        if (kids := self._rkids.get(rk)) is None:
            reg = store.get_json_artifact(rloc)
            kids = self._rkids[rk] = {e["key_id"] for e in reg.get("entries", ()) if isinstance(e, Mapping)} | set(reg.get("keys", ()))
        if integ.key_id not in kids: raise ClosedValidationError("verifier: key not in registry snapshot")
        self._verify_sig(env_dict, domain_prefix, self._raw[integ.key_id], integ, rloc.content_digest)
def _raises(fragment: str, fn: Callable[[], Any]) -> None:
    with pytest.raises(ClosedValidationError) as info: fn()
    _expect(fragment in str(info.value), f"{fragment!r} not in {info.value}")
def _iso_us(us: int, *, secs: bool = False) -> str:
    return (_EPOCH + datetime.timedelta(microseconds=us)).strftime("%Y-%m-%dT%H:%M:%SZ" if secs else "%Y-%m-%dT%H:%M:%S.%fZ")
def _loc(schema: str, tag: str) -> ArtifactLocator: return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs({"tag": tag}))
@pytest.fixture(scope="module")
def s16_keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, rbt._Key]:
    directory, out = tmp_path_factory.mktemp("s16_stab_keys"), {}
    for name in S16_ALL_SIGNER_NAMES:
        pem = directory / f"{name}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
        raw32 = gov_p1.raw_public_key_from_pem(pem); out[name] = rbt._Key(pem, raw32, gov_p1.key_id_for(raw32))
    return out
def _build_signed_registry(store: Any, keys: Mapping[str, rbt._Key]) -> ArtifactLocator:
    anchor = keys["trust_anchor"]
    unsigned = {"$schema": "smart_ads/key_authorization_registry/v1", "trust_anchor_id": "anchor:s16-unit", "epoch": 1, "issued_at_utc": "2026-09-01T00:00:00Z", "entries": build_s16_registry_entries(keys), "integrity": {"key_id": anchor.key_id, "key_registry_snapshot_locator": None}}
    return store.put_json_artifact(unsigned["$schema"], gov_p1.sign_envelope(unsigned, gov_p1.DOMAIN_PREFIXES["key_authorization_registry/v1"], anchor.pem))
@pytest.fixture(scope="module")
def s15_base(s16_keys: dict[str, rbt._Key], tmp_path_factory: pytest.TempPathFactory) -> SimpleNamespace:
    tmp_dir = tmp_path_factory.mktemp("s15_base_world"); fs_store = FilesystemCellObjectStore(tmp_dir / "store")
    reg_loc = _build_signed_registry(fs_store, s16_keys); s = seed_s15_cutover_world(tmp_dir / "seed", fs_store, s16_keys, reg_loc)
    base_blobs = {ref: fs_store.get_bytes(ref) for ref in fs_store.iter_object_refs()}
    kmap = (("run", "run_loc"), ("manifest", "man_loc"), ("mvr", "mvr_loc"), ("payload", "pay_loc"), ("att", "att_loc"), ("att_proof", "rep_loc"), ("g4", "g4_loc"), ("g4_profile", "prof_loc"), ("cut", "cut_loc"), ("head", "head_loc"), ("transition", "trn_loc"), ("certificate", "cert_loc"), ("release", "seam_loc"), ("dep_res", "dep_loc"), ("ff", "ff_loc"), ("del", "dg_loc"), ("cut_rb_loc", "rb_loc"))
    return SimpleNamespace(base_blobs=base_blobs, keys=s16_keys, anchor_key=s16_keys["trust_anchor"], verifier=_S16UnitVerifier(s16_keys, s16_keys["trust_anchor"]), reg_loc=reg_loc, **{b: s[a] for a, b in kmap}, **{k: s[k] for k in ("cut_proof", "cut_core", "dep_proof", "ff_s", "rb_s", "tri_digest", "cut_ts", "cut_ts_us", "c_sha", "flag_key", "routing_target", "disabled_legacy_route", "cert_until", "g4_until", "adp_ref", "flg_ref", "cond_ref", "reg_snap")})
def _clone_store(src: InMemoryCellObjectStore) -> InMemoryCellObjectStore:
    dst = InMemoryCellObjectStore(); dst._blobs.update(src._blobs); return dst
def _clone_world(base: SimpleNamespace) -> SimpleNamespace:
    store = InMemoryCellObjectStore(); store._blobs.update(base.base_blobs if hasattr(base, "base_blobs") else base.store._blobs)
    return SimpleNamespace(**{k: v for k, v in vars(base).items() if k not in ("base_blobs", "cut_core", "store")}, store=store, cut_core=copy.deepcopy(base.cut_core))
def _sign_put(store: Any, keys: Mapping[str, rbt._Key], reg_loc: ArtifactLocator, doc: Mapping[str, Any], role: str) -> ArtifactLocator:
    schema, key = str(doc["$schema"]), keys[role]
    return store.put_json_artifact(schema, gov_p1.sign_envelope({**_strip(doc), "integrity": P1Integrity(key.key_id, reg_loc).to_dict()}, _resolve_p1_prefix(schema), key.pem))
def _make_clk(store: Any, keys: Mapping[str, rbt._Key], reg_loc: ArtifactLocator, tag: str, ts_us: int, *, unc_ms: int = 10) -> ArtifactLocator: return _sign_put(store, keys, reg_loc, ClockAttestation(f"clock:{tag}", _iso_us(ts_us), unc_ms, _iso_us(ts_us - 60_000_000, secs=True), _iso_us(ts_us + 120_000_000, secs=True), 600).to_dict(), "clock")

def _make_bucket_wide_clk(w: SimpleNamespace, idx: int, *, err: int = 0, gw: int = 100_001, healthy: bool = True, obs_flag: bool = True, route: str | None = None, signer: str = "monitoring_verifier", suffix: str = "ok") -> ArtifactLocator:
    rt, fk = route or w.routing_target, w.flag_key
    start, end = compute_stabilization_bucket_window(w.cut_ts, idx)
    start_us = w.cut_ts_us + idx * 3_600_000_000
    end_us, mid = start_us + 3_600_000_000, _iso_us(start_us + 1_000)
    cs, ce = _make_clk(w.store, w.keys, w.reg_loc, f"bs-{idx}-{suffix}", start_us), _make_clk(w.store, w.keys, w.reg_loc, f"be-{idx}-{suffix}", end_us)
    core = {
        "$schema": StabilizationHourBucket.SCHEMA, "bucket_id": f"stab-{idx:03d}-{suffix}", "migration_run_context_locator": w.run_loc.to_dict(),
        "cutover_execution_result_locator": w.cut_loc.to_dict(), "cutover_execution_result_digest": w.cut_loc.content_digest, "tripartite_cutover_digest": w.tri_digest,
        "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "flag_key": fk, "routing_target": rt, "effective_cutover_at_utc": w.cut_ts, "bucket_index": idx, "bucket_start_at_utc": start,
        "bucket_end_at_utc": end, "gateway_query_count": gw, "error_count": err, "slo_max_error_rate_ppm": 10, "expected_baseline_query_count": 90_000,
        "baseline_source_ref": "baseline:hourly", "telemetry_source_ref": "telemetry:prom", "evaluated_at_utc": end, "clock_attestation_locator": ce.to_dict(),
        "slo_met": bool(healthy and obs_flag and gw > 0 and err * 100_000 < gw),
        "monitor_heartbeat": {"monitor_ref": "mon:health", "healthy": healthy, "status_code": "healthy" if healthy else "unhealthy", "heartbeat_at_utc": mid, "clock_attestation_locator": cs.to_dict()},
        "flag_routing_evidence": [{"source_ref": "src:conductor", "observed_flag_key": fk, "observed_flag_enabled": obs_flag, "observed_routing_target": rt, "observed_at_utc": start, "clock_attestation_locator": cs.to_dict()}, {"source_ref": "src:hermes", "observed_flag_key": fk, "observed_flag_enabled": True, "observed_routing_target": rt, "observed_at_utc": mid, "clock_attestation_locator": cs.to_dict()}],
    }
    return _sign_put(w.store, w.keys, w.reg_loc, core, signer)
@pytest.fixture(scope="module")
def stab_world(s15_base: SimpleNamespace, s16_keys: dict[str, rbt._Key]) -> SimpleNamespace:
    w = _clone_world(s15_base)
    buckets = [_make_bucket_wide_clk(w, i) for i in range(336)]
    end, end_us = compute_stabilization_coverage_end_utc(w.cut_ts), w.cut_ts_us + 336 * 3_600_000_000
    comp_clk = _make_clk(w.store, s16_keys, w.reg_loc, "comp", end_us)
    comp_core = {
        "$schema": StabilizationPeriodCompletionRecord.SCHEMA, "completion_id": "comp-s16-01", "migration_run_context_locator": w.run_loc.to_dict(),
        "cutover_effect_proof_locator": w.cut_proof.to_dict(), "cutover_execution_result_locator": w.cut_loc.to_dict(), "cutover_execution_result_digest": w.cut_loc.content_digest,
        "tripartite_cutover_digest": w.tri_digest, "consumer_feature_flag_contract_locator": w.ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": w.dg_loc.to_dict(),
        "flag_key": w.flag_key, "routing_target": w.routing_target, "effective_cutover_at_utc": w.cut_ts, "coverage_start_at_utc": w.cut_ts,
        "coverage_end_at_utc": end, "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": 336, "gap_count": 0, "completed_at_utc": end, "clock_attestation_locator": comp_clk.to_dict(),
    }
    w.buckets, w.end_utc, w.end_us = buckets, end, end_us
    w.comp_loc = _sign_put(w.store, s16_keys, w.reg_loc, comp_core, "stabilization_verifier")
    w.roles, w.pins = {role: s16_keys[role].key_id for role in S16_STABILIZATION_ROLE_KEYS}, s16_pins(s16_keys, stab=True)
    rh, rg = make_completion_retention_head(w.store, lambda d, r: _sign_put(w.store, s16_keys, w.reg_loc, d, r), s16_keys, w.reg_loc, run_loc=w.run_loc, comp_loc=w.comp_loc, issued_at_utc=end)
    w.ret_head, w.ret_gen, w.comp_root = rh, rg, ArtifactLocator.from_dict(w.store.get_json_artifact(rh)["live_root_locators"][0])
    w.comp_pins = {**w.pins, **s16_inc_pins(s16_keys), **s16_ret_pins(s16_keys), "retention_root_set_head_locator": rh}
    return w

_OBS_SEQ = __import__("itertools").count(1)
def _comp_kw(stab_world: SimpleNamespace, store: Any, obs: tuple[ArtifactLocator, ...] = (), *, issued_at_utc: str | None = None, head_signer: str = "retention_root_set_service", root_signer: str = "retention_authority") -> dict[str, Any]:
    if not obs and issued_at_utc is None and head_signer == "retention_root_set_service" and root_signer == "retention_authority": return stab_world.comp_pins
    n = next(_OBS_SEQ)
    rh, _ = make_completion_retention_head(store, lambda d, r: _sign_put(store, stab_world.keys, stab_world.reg_loc, d, r), stab_world.keys, stab_world.reg_loc, cell_ref=f"cell:obs-{n}", run_loc=stab_world.run_loc, comp_loc=stab_world.comp_loc, issued_at_utc=issued_at_utc or stab_world.end_utc, observed=obs, tag=f"obs-{n}", head_signer=head_signer, root_signer=root_signer)
    return {**stab_world.comp_pins, "retention_root_set_head_locator": rh}
def test_module_hygiene_and_exports() -> None:
    src = Path(sv.__file__)
    _expect(not scan_pure_layer_ast_violations(src.read_text(encoding="utf-8"), filename=str(src)), "application purity")
    expect_line_budgets(src, Path(__file__))
    expect_no_asserts(src, Path(__file__))
    for sym in ("verify_stabilization_hour_bucket", "verify_stabilization_period_completion", "S16_STABILIZATION_ROLE_KEYS"):
        _expect(sym in app_pkg.__all__ and hasattr(app_pkg, sym), f"{sym} exported")
def test_verify_stabilization_hour_bucket_pass_and_negatives(stab_world: SimpleNamespace) -> None:
    res = verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **stab_world.pins)
    _expect(res.slo_ok and res.identity_ok and res.role_keys_pinned, "bucket 0 PASS")
    neg_w = SimpleNamespace(**{**vars(stab_world), "store": _clone_store(stab_world.store)})
    for name, b_loc in (("slo_breach", _make_bucket_wide_clk(neg_w, 2, err=1, gw=100_000, suffix="eb")), ("zero_queries", _make_bucket_wide_clk(neg_w, 2, err=0, gw=0, suffix="zq")), ("unhealthy_hb", _make_bucket_wide_clk(neg_w, 2, healthy=False, suffix="uh")), ("flag_off", _make_bucket_wide_clk(neg_w, 2, obs_flag=False, suffix="fo")), ("route_drift", _make_bucket_wide_clk(neg_w, 2, route="/legacy", suffix="rd"))):
        _raises("stabilization", lambda loc=b_loc: verify_stabilization_hour_bucket(store=neg_w.store, bucket_locator=loc, cutover_effect_proof_locator=neg_w.cut_proof, signature_verifier=neg_w.verifier, **neg_w.pins))
        checked = verify_stabilization_hour_bucket(store=neg_w.store, bucket_locator=b_loc, cutover_effect_proof_locator=neg_w.cut_proof, signature_verifier=neg_w.verifier, require_healthy=False, **neg_w.pins)
        _expect((not checked.slo_ok) or (not checked.identity_ok), f"{name} marked disqualifying")
    wrong_role = _make_bucket_wide_clk(neg_w, 3, signer="cutover_executor", suffix="wr")
    _raises("role_key_ids", lambda: verify_stabilization_hour_bucket(store=neg_w.store, bucket_locator=wrong_role, cutover_effect_proof_locator=neg_w.cut_proof, signature_verifier=neg_w.verifier, **neg_w.pins))
    _raises("expected_clock_key_id: required", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, **{**stab_world.pins, "expected_clock_key_id": None}, signature_verifier=stab_world.verifier))
    _raises("must be distinct", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, **{**stab_world.pins, "expected_clock_key_id": stab_world.roles["monitoring_verifier"]}, signature_verifier=stab_world.verifier))


def _inc_stub(stab_world: SimpleNamespace, store: InMemoryCellObjectStore, trans_utc: str, comp_utc: str, tag: str, *, reg_loc: ArtifactLocator | None = None, ev_utc: str | None = None, cut_loc: ArtifactLocator | None = None, cut_proof: ArtifactLocator | None = None, cut_ts: str | None = None, unc_ms: int = 0, clk_offset_ms: int = 0, omit_ep: bool = False) -> ArtifactLocator:
    reg, ev_ts = reg_loc or stab_world.reg_loc, ev_utc or trans_utc
    sf = lambda d, r: _sign_put(store, stab_world.keys, reg, d, r)
    base_us = round((datetime.datetime.fromisoformat(ev_ts.replace("Z", "+00:00")) - _EPOCH).total_seconds() * 1_000_000)
    trans_us, comp_us = (round((datetime.datetime.fromisoformat(u.replace("Z", "+00:00")) - _EPOCH).total_seconds() * 1_000_000) for u in (trans_utc, comp_utc))
    ev_ms, c_loc, c_prf = base_us // 1000, cut_loc or stab_world.cut_loc, cut_proof or stab_world.cut_proof
    eff_us = max(trans_us, (ev_ms + 5) * 1000)
    rbk_ms = max(eff_us // 1000 + 1, ev_ms + 6)
    comp_us = max(comp_us, (rbk_ms + 5) * 1000)
    clk = _make_clk(store, stab_world.keys, reg, f"stub-{tag}", comp_us, unc_ms=unc_ms)
    auth_loc, pre_loc, subj = put_inc_auth_stub(store, sf, stab_world.run_loc, c_prf, c_loc, stab_world.buckets[1], tag=tag, pre_iso=_iso_us(base_us), issued_utc=_iso_us(base_us + 1_000), valid_until_utc=_iso_us(max((ev_ms + 600_000) * 1000, comp_us + 60_000_000)))
    evs = make_inc_events_stub(sf, stab_world.run_loc, stab_world.flag_key, stab_world.routing_target, tog_iso=_iso_us((ev_ms + 2) * 1000), ack_iso=_iso_us((ev_ms + 3) * 1000), drn_iso=_iso_us((ev_ms + 4) * 1000), rbk_iso=_iso_us(rbk_ms * 1000), tag=tag, unc_ms=unc_ms, tog_ms=ev_ms + 2, ack_ms=ev_ms + 3, drn_ms=ev_ms + 4, rbk_ms=rbk_ms, auth_loc=auth_loc, clk_offset_ms=clk_offset_ms)
    res_loc = sf({"$schema": "smart_ads/incident_rollback_result/v1", "incident_rollback_result_id": f"inc-{tag}", "migration_run_context_locator": stab_world.run_loc.to_dict(), "cutover_effect_proof_locator": c_prf.to_dict(), "cutover_execution_result_locator": c_loc.to_dict(), "cutover_execution_result_digest": c_loc.content_digest, "tripartite_cutover_digest": stab_world.tri_digest, "effective_cutover_at_utc": cut_ts or stab_world.cut_ts, "disqualifying_evidence_locators": [stab_world.buckets[1].to_dict()], "rollback_prestate_locator": pre_loc.to_dict(), "toggle_event_locator": evs["tog"].to_dict(), "feature_flag_ack_locator": evs["ack"].to_dict(), "rollback_drain_locator": evs["drn"].to_dict(), "feature_flag_readback_locator": evs["rbk"].to_dict(), "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": stab_world.c_sha, "consumer_deployment_readback_locator": (rb_l := ArtifactLocator.from_dict(store.get_json_artifact(c_loc)["consumer_deployment_readback_locator"]) if cut_loc else stab_world.rb_loc).to_dict(), "consumer_deployment_readback_digest": rb_l.content_digest, "consumer_feature_flag_contract_locator": stab_world.ff_loc.to_dict(), "ibvi_ads_delegation_contract_locator": stab_world.dg_loc.to_dict(), "flag_key": stab_world.flag_key, "routing_target": stab_world.routing_target, "final_flag_enabled": False, "write_plane_and_ibvi_ads_preserved": True, "effective_legacy_path_transition_at_utc": _iso_us(eff_us), "completed_at_utc": _iso_us(comp_us), "clock_attestation_locator": clk.to_dict()}, "rollback_executor")
    if not omit_ep:
        ib, il = {"migration_run_context_locator": stab_world.run_loc.to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}, {"authorization_locator": auth_loc.to_dict(), "single_use_nonce": f"nonce-{tag}", "subject": subj}
        rsv = sf({"$schema": AuthorizationReservationRecord.SCHEMA, **ib, **il, "reservation_id": f"rsv:{tag}", "authorization_receipt_digest": auth_loc.content_digest, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": _iso_us(base_us + 1_500)}, "reservation_service")
        exe = sf({"$schema": ExecutionReceipt.SCHEMA, **ib, **il, "execution_id": f"exe:{tag}", "reservation_locator": rsv.to_dict(), "execution_status": "succeeded", "action_result_locator": res_loc.to_dict(), "executed_at_utc": _iso_us(comp_us + 50)}, "rollback_executor")
        cns = sf({"$schema": AuthorizationConsumptionRecord.SCHEMA, **ib, "consumption_id": f"cns:{tag}", "authorization_locator": auth_loc.to_dict(), "authorization_receipt_digest": auth_loc.content_digest, "reservation_locator": rsv.to_dict(), "execution_locator": exe.to_dict(), "single_use_nonce": f"nonce-{tag}", "consumption_status": "consumed", "consumed_at_utc": _iso_us(comp_us + 100)}, "consumption_ledger")
        sf({"$schema": EffectProof.SCHEMA, **ib, "effect_proof_id": f"efp:{tag}", "authorization_locator": auth_loc.to_dict(), "reservation_locator": rsv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cns.to_dict(), "action_result_locator": res_loc.to_dict(), "verified_at_utc": _iso_us(comp_us + 150)}, "readiness_builder")
    return res_loc

def test_verify_stabilization_completion_pass_and_negatives(stab_world: SimpleNamespace) -> None:
    comp = verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins)
    _expect(comp.bucket_count_verified == 336 and comp.role_keys_pinned, "336-hour completion PASS")
    comp_doc = stab_world.store.get_json_artifact(stab_world.comp_loc); swapped = list(comp_doc["bucket_locators"]); swapped[4], swapped[5] = swapped[5], swapped[4]
    swapped_loc = _sign_put(stab_world.store, stab_world.keys, stab_world.reg_loc, {**comp_doc, "bucket_locators": swapped}, "stabilization_verifier")
    _raises("bucket_index", lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=swapped_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    inc_res = _inc_stub(stab_world, s_win := _clone_store(stab_world.store), "2026-12-02T12:00:00.000000Z", "2026-12-02T12:00:01.000000Z", "w01")
    _raises("incident rollback detected", lambda: verify_stabilization_period_completion(store=s_win, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(inc_res,), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_win, (inc_res,))))
    _make_bucket_wide_clk(w_bad := SimpleNamespace(**{**vars(stab_world), "store": _clone_store(stab_world.store)}), 2, healthy=False, suffix="coexist-fail")
    _raises("disqualifying bucket detected in store", lambda: verify_stabilization_period_completion(store=w_bad.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=w_bad.verifier, **stab_world.comp_pins))

def test_completion_window_half_open_and_post_window_rollback(stab_world: SimpleNamespace) -> None:
    end_us = stab_world.end_us
    at_end_us, after_end_us, inside_end_us = end_us, end_us + 3_600_000_000, end_us - 1_000
    s_post = _clone_store(stab_world.store)
    at_end = _inc_stub(stab_world, s_post, _iso_us(at_end_us), _iso_us(after_end_us), "at-end")
    after_end = _inc_stub(stab_world, s_post, _iso_us(after_end_us), _iso_us(after_end_us + 1_000_000), "after-end")
    def _ep_of(res_l: ArtifactLocator) -> ArtifactLocator: return next(ArtifactLocator.from_digest(EffectProof.SCHEMA, r.removeprefix("cell-object:")) for r in s_post.iter_object_refs() if (b := s_post.get_bytes(r)).startswith(b'{"$schema":"smart_ads/effect_proof/v1"') and res_l.content_digest.encode() in b)
    at_ep, after_ep = _ep_of(at_end), _ep_of(after_end)
    _raises("requires its retained EffectProof", lambda: verify_stabilization_period_completion(store=s_post, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(after_end,), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_post, (after_end,))))
    _expect(verify_stabilization_period_completion(store=s_post, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(at_end, at_ep, after_end, after_ep), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_post, sort_artifact_locators((at_end, at_ep, after_end, after_ep)))).bucket_count_verified == 336, "post-window passes")
    s_in = _clone_store(stab_world.store)
    inside_end = _inc_stub(stab_world, s_in, _iso_us(inside_end_us), _iso_us(after_end_us), "inside-end")
    _raises("incident rollback detected", lambda: verify_stabilization_period_completion(store=s_in, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(inside_end,), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_in, (inside_end,))))
    _raises("incident rollback detected in store", lambda: verify_stabilization_period_completion(store=s_in, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    _build_signed_registry(s_post, {**stab_world.keys, "trust_anchor": stab_world.keys["upstream"]})
    other_run, after_doc = _loc("smart_ads/migration_run_context/v1", "other-run"), s_post.get_json_artifact(after_end)
    _sign_put(s_post, stab_world.keys, stab_world.reg_loc, {**after_doc, "migration_run_context_locator": other_run.to_dict()}, "rollback_executor")
    class _PinVer:
        def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: Any) -> None:
            if envelope["integrity"]["key_registry_snapshot_locator"]["content_digest"] != stab_world.reg_loc.content_digest: raise ClosedValidationError("pinned registry mismatch")
            stab_world.verifier.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
    _expect(verify_stabilization_period_completion(store=s_post, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(after_ep,), signature_verifier=_PinVer(), **_comp_kw(stab_world, s_post, (after_ep,))).bucket_count_verified == 336, "pinned post-window")
    s_ext = _clone_store(s_post)
    other_reg = _build_signed_registry(s_ext, {**stab_world.keys, "trust_anchor": stab_world.keys["upstream"]})
    other_ext = _sign_put(s_ext, stab_world.keys, other_reg, {**after_doc, "incident_rollback_result_id": "inc-same-run-after-new-reg"}, "rollback_executor")
    _raises("pinned registry mismatch", lambda: verify_stabilization_period_completion(store=s_ext, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(other_ext,), signature_verifier=_PinVer(), **_comp_kw(stab_world, s_ext, (other_ext,))))
    s_in_new_reg = _clone_store(stab_world.store)
    _sign_put(s_in_new_reg, stab_world.keys, other_reg, {**s_in.get_json_artifact(inside_end), "incident_rollback_result_id": "inc-in-new-reg"}, "rollback_executor")
    _raises("pinned registry mismatch", lambda: verify_stabilization_period_completion(store=s_in_new_reg, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=_PinVer(), **stab_world.comp_pins))
    s_bad_chron = _clone_store(stab_world.store)
    _sign_put(s_bad_chron, stab_world.keys, stab_world.reg_loc, {**after_doc, "incident_rollback_result_id": "inc-bad-chron", "completed_at_utc": _iso_us(after_end_us - 60_000_000)}, "rollback_executor")
    _raises("must not precede", lambda: verify_stabilization_period_completion(store=s_bad_chron, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    s_post.put_bytes(Path(sv.__file__).read_bytes())
    s_post.put_bytes(b'{not-json "$schema":"smart_ads/incident_rollback_result/v1"}')
    s_post.put_bytes(b'{"$schema":"smart_ads/incident_rollback_result/v1"}')
    _expect(verify_stabilization_period_completion(store=s_post, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=_PinVer(), **_comp_kw(stab_world, s_post, ())).bucket_count_verified == 336, "non-JSON ignored")
def _mutate_chain(s15_base: SimpleNamespace, mode: str) -> tuple[SimpleNamespace, ArtifactLocator]:
    w = _clone_world(s15_base)
    sign_fn = lambda d, r: _sign_put(w.store, w.keys, w.reg_loc, d, r)
    ctx = S15CheckContext(w.store, w.verifier, True, False, None, None, None, None, None, StdlibParquetLandingCodec(), None)
    if mode.startswith("pop_"):
        refs = {"pop_trn": w.trn_loc.object_ref, "pop_mvr": w.mvr_loc.object_ref, "pop_seam": w.seam_loc.object_ref, "pop_rb": w.rb_loc.object_ref, "pop_ff": w.ff_loc.object_ref, "pop_dg": w.dg_loc.object_ref, "pop_dep_res": w.dep_loc.object_ref, "pop_cond": w.cond_ref}
        w.store._blobs.pop(refs[mode])
        return w, w.cut_proof
    if mode in ("preds_empty", "ver_early", "cert_until", "nonce_reuse"):
        kw = {"preds_empty": {"preds": ()}, "ver_early": {"verified_at_utc": _iso_us(w.cut_ts_us + 7_200_000_000)}, "cert_until": {"target_patch": {"live_certification_certificate_valid_until_utc": _iso_us(w.cut_ts_us + 599_000_000, secs=True)}}, "nonce_reuse": {"nonce": "nonce-att-0001"}}[mode]
        return w, rewire_cut_effect(w.store, sign_fn, w, **kw)
    if mode == "mvr_trunc":
        trunc = [ArtifactLocator.from_dict(x) for x in w.store.get_json_artifact(w.mvr_loc)["resolved_locator_set"][:-1]]
        rewire_from_manifest(w.store, sign_fn, ctx, w, recompute_mvr=False, mvr_patch={"resolved_locator_set": [x.to_dict() for x in trunc], "resolved_graph_digest": compute_resolved_graph_digest(trunc)})
        return w, w.cut_proof
    if mode == "prof_until":
        w.prof_loc = sign_fn({**_strip(w.store.get_json_artifact(w.prof_loc)), "valid_until_utc": _iso_us(w.cut_ts_us - 5_000_000, secs=True)}, "gate4_policy_owner")
        rewire_from_manifest(w.store, sign_fn, ctx, w, recompute_mvr=False)
        return w, w.cut_proof
    return _mutate_live_cert_chain(w, sign_fn, ctx, mode)
def _mutate_live_cert_chain(w: SimpleNamespace, sign_fn: Any, ctx: S15CheckContext, mode: str) -> tuple[SimpleNamespace, ArtifactLocator]:
    trn, cert, head = _strip(w.store.get_json_artifact(w.trn_loc)), _strip(w.store.get_json_artifact(w.cert_loc)), _strip(w.store.get_json_artifact(w.head_loc))
    if mode == "trn_null_7b":
        w.trn_loc = sign_fn({**trn, "certification_7b_locator": None}, "certification_transition_authority")
    elif mode == "trn_alt_g3":
        w.trn_loc = sign_fn({**trn, "gate3_selection_locator": _loc("smart_ads/gate3_selection_receipt/v1", "alt-g3").to_dict()}, "certification_transition_authority")
    if mode in ("trn_null_7b", "trn_alt_g3", "cert_late", "cert_fp"):
        patch = {"cert_late": {"issued_at_utc": _iso_us(w.cut_ts_us + 30_000_000, secs=True)}, "cert_fp": {"certified_fingerprint_digest": _SHA_B}}.get(mode, {})
        w.cert_loc = sign_fn({**cert, "transition_locator": w.trn_loc.to_dict(), **patch}, "certification_transition_authority")
    head_cert = _loc(LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, "other-cert") if mode == "head_alt_cert" else w.cert_loc
    w.head_loc = sign_fn({**head, "transition_locator": w.trn_loc.to_dict(), "certificate_locator": head_cert.to_dict()}, "certification_head_service")
    man = _strip(w.store.get_json_artifact(w.man_loc))
    rep_slots = {"live_certification_transition": w.trn_loc.to_dict(), "live_certification_certificate": w.cert_loc.to_dict()}
    man["live_certification_head_locator"] = w.head_loc.to_dict()
    man["prerequisite_locators"] = [{"slot": s["slot"], "locator": rep_slots.get(s["slot"], s["locator"])} for s in man["prerequisite_locators"]]
    w.man_loc = sign_fn(man, "readiness_builder")
    rewire_from_manifest(w.store, sign_fn, ctx, w, recompute_mvr=False)
    return w, w.cut_proof
def test_s16_cutover_chain_and_previous_clock_negatives(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace, stab_world: SimpleNamespace) -> None:
    for label, mode in (
        ("predecessor_locators", "preds_empty"), ("verified_at_utc", "ver_early"), ("exceeds profile", "prof_until"), ("cert_valid_until_utc", "cert_until"),
        ("finalized <= issued <= published", "cert_late"), ("certified_fingerprint_digest", "cert_fp"), ("head.certificate_locator", "head_alt_cert"),
        ("missing", "pop_trn"), ("expected JSON object mapping", "trn_null_7b"), ("gate3_selection_locator", "trn_alt_g3"), ("single_use_nonce", "nonce_reuse"),
        ("missing", "pop_mvr"), ("missing", "pop_seam"), ("missing", "pop_rb"), ("missing", "pop_cond"), ("missing", "pop_ff"), ("missing", "pop_dep_res"),
        ("missing", "pop_dg"), ("differs from recomputed manifest closure", "mvr_trunc"),
    ):
        w, proof = _mutate_chain(s15_base, mode); _raises(label, lambda w_=w, p_=proof: verify_stabilization_hour_bucket(store=w_.store, bucket_locator=_make_bucket_wide_clk(w_, 0, suffix=mode), cutover_effect_proof_locator=p_, signature_verifier=w_.verifier, **stab_world.pins))
    bad_head_w = _clone_world(s15_base); bad_head_w.cut_core["reservation_observed_head_locator"] = _loc("smart_ads/live_certification_head/v1", "alt-head").to_dict()
    bad_head_w.cut_loc = _sign_put(bad_head_w.store, s16_keys, bad_head_w.reg_loc, bad_head_w.cut_core, "cutover_executor")
    _raises("observed_head", lambda: verify_stabilization_hour_bucket(store=bad_head_w.store, bucket_locator=_make_bucket_wide_clk(bad_head_w, 0, suffix="bh"), cutover_effect_proof_locator=rewire_cut_effect(bad_head_w.store, lambda d, r: _sign_put(bad_head_w.store, s16_keys, bad_head_w.reg_loc, d, r), bad_head_w), signature_verifier=bad_head_w.verifier, **stab_world.pins))
    ts_cur, ts_prev = stab_world.cut_ts_us + 400 * 3_600_000_000, stab_world.cut_ts_us + 399 * 3_600_000_000
    cur_clk = ClockAttestation.from_dict(stab_world.store.get_json_artifact(_make_clk(stab_world.store, s16_keys, stab_world.reg_loc, "oc", ts_cur)), require_signed=True)
    bad_prev_loc = _sign_put(stab_world.store, s16_keys, stab_world.reg_loc, ClockAttestation("clock:op", _iso_us(ts_prev), 10, _iso_us(ts_prev - 60_000_000, secs=True), _iso_us(ts_prev + 120_000_000, secs=True), 600).to_dict(), "monitoring_verifier")
    _raises("previous_clock.integrity.key_id", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, clock=cur_clk, previous_clock=ClockAttestation.from_dict(stab_world.store.get_json_artifact(bad_prev_loc), require_signed=True), signature_verifier=stab_world.verifier, **stab_world.pins))
def test_cutover_rejects_pre_io_before_reservation_within_overlapping_clocks(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace) -> None:
    w, t = _clone_world(s15_base), s15_base.cut_ts_us; sf = lambda d, r: _sign_put(w.store, s16_keys, w.reg_loc, d, r)
    w.cut_core.update(reservation_clock_attestation_locator=_make_clk(w.store, s16_keys, w.reg_loc, "ov-r", t).to_dict(), pre_io_clock_attestation_locator=_make_clk(w.store, s16_keys, w.reg_loc, "ov-p", t).to_dict(), effective_cutover_at_utc=_iso_us(t - 8_000))
    w.cut_loc = sf(w.cut_core, "cutover_executor")
    old_a = _strip(w.store.get_json_artifact(ArtifactLocator.from_dict(w.store.get_json_artifact(w.cut_proof)["authorization_locator"])))
    subj = {**old_a["subject"], "consumer_deployment_readback_locator": w.cut_core["consumer_deployment_readback_locator"], "consumer_deployment_readback_digest": w.cut_core["consumer_deployment_readback_digest"]}
    preds = [p.to_dict() for p in sort_artifact_locators((w.man_loc, w.mvr_loc, w.att_loc, w.rep_loc, w.g4_loc, w.seam_loc), field_name="preds")]
    base = {"migration_run_context_locator": w.run_loc.to_dict(), "action": "cutover_execution", "dag_slot": "cutover_effect_proof"}
    auth = sf({"$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:ov", "subject": subj, "parameters_digest": _SHA_C, "predecessor_locators": preds, "approving_principal_ref": "principal:cut-01", "single_use_nonce": "nonce-ov", "issued_at_utc": _iso_us(t), "valid_until_utc": _iso_us(t + 270_000_000)}, "cutover_authorizer")
    link = {"authorization_locator": auth.to_dict(), "single_use_nonce": "nonce-ov", "subject": subj}
    resv = sf({"$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "reservation_id": "resv:ov", "authorization_receipt_digest": auth.content_digest, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": _iso_us(t + 8_000)}, "reservation_service")
    exe = sf({"$schema": ExecutionReceipt.SCHEMA, **base, **link, "execution_id": "exec:ov", "reservation_locator": resv.to_dict(), "execution_status": "succeeded", "action_result_locator": w.cut_loc.to_dict(), "executed_at_utc": _iso_us(t + 20_000)}, "cutover_executor")
    cons = sf({"$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": "cons:ov", "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "single_use_nonce": "nonce-ov", "consumption_status": "consumed", "consumed_at_utc": _iso_us(t + 25_000)}, "consumption_ledger")
    proof = sf({"$schema": EffectProof.SCHEMA, **base, "effect_proof_id": "proof:ov", "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(), "action_result_locator": w.cut_loc.to_dict(), "verified_at_utc": _iso_us(t + 30_000)}, "readiness_builder")
    _raises("reservation.reserved_at_utc later than effective_cutover_at_utc", lambda: sv.verify_s16_cutover_chain(sv.make_s16_check_context(store=w.store, signature_verifier=w.verifier, require_signed=True, allow_unpinned=False, required_roles=S16_STABILIZATION_ROLE_KEYS, **s16_pins(s16_keys, stab=True)), proof, w.cut_loc, label="ov"))
def test_s16_s15_mvr_compat_seam_signer_and_completion_readback(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace, stab_world: SimpleNamespace) -> None:
    s15_schema, s15_prof = "sha256:a0f5b65d9a1ca05a3f82b0fb256dca027d3cc68e0afa3befa544127ae3006e83", "sha256:5a5e282e70231b2c8b1268382099a3047551f0837d6ef0f403e694a6c9bff2e8"
    for schema_dig, prof_dig, expect_err in ((s15_schema, s15_prof, None), (s15_schema, None, "pair mismatch")):
        w = _clone_world(s15_base)
        sf = lambda d, r, w_=w: _sign_put(w_.store, w_.keys, w_.reg_loc, d, r)
        rewire_from_manifest(w.store, sf, S15CheckContext(w.store, w.verifier, True, False, None, None, None, None, None, StdlibParquetLandingCodec(), None), w, recompute_mvr=False, mvr_patch={"schema_bundle_digest": schema_dig, **({"profile_inventory_digest": prof_dig} if prof_dig else {})})
        kw_mvr = {**stab_world.pins, **({"expected_validator_identity": replace(stab_world.pins["expected_validator_identity"], profile_inventory_digest=s15_prof)} if prof_dig == s15_prof else {})}
        fn = lambda w_=w, kw_=kw_mvr: verify_stabilization_hour_bucket(store=w_.store, bucket_locator=_make_bucket_wide_clk(w_, 0, suffix="mvr"), cutover_effect_proof_locator=w_.cut_proof, signature_verifier=w_.verifier, **kw_)
        _raises(expect_err, fn) if expect_err else _expect(fn().role_keys_pinned, "historical S15 mvr pair accepted")
    _raises("protected_release_verifier", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **{**stab_world.pins, "role_key_ids": {**stab_world.roles, "protected_release_verifier": s16_keys["upstream"].key_id}}))
    s_no_rb = _clone_store(stab_world.store); s_no_rb._blobs.pop(stab_world.rb_loc.object_ref)
    _raises("missing", lambda: verify_stabilization_period_completion(store=s_no_rb, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
def test_s16_readiness_semantics_and_delayed_rollback_negatives(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace, stab_world: SimpleNamespace) -> None:
    w_cs = _clone_world(s15_base)
    sf_cs = lambda d, r: _sign_put(w_cs.store, w_cs.keys, w_cs.reg_loc, d, r)
    mutate_consumer_adapter(w_cs.store, sf_cs, w_cs)
    rewire_from_manifest(w_cs.store, sf_cs, S15CheckContext(w_cs.store, w_cs.verifier, True, False, None, None, None, None, None, StdlibParquetLandingCodec(), None), w_cs, recompute_mvr=True)
    _raises("tripartite_consumer.adapter_git_artifact", lambda: verify_stabilization_hour_bucket(store=w_cs.store, bucket_locator=_make_bucket_wide_clk(w_cs, 0, suffix="cs"), cutover_effect_proof_locator=w_cs.cut_proof, signature_verifier=w_cs.verifier, **stab_world.pins))
    w_rb = _clone_world(s15_base)
    sf_rb = lambda d, r: _sign_put(w_rb.store, w_rb.keys, w_rb.reg_loc, d, r)
    man_rb = _strip(w_rb.store.get_json_artifact(w_rb.man_loc))
    rb_old = ArtifactLocator.from_dict(next(s["locator"] for s in man_rb["prerequisite_locators"] if s["slot"] == "rollback_test_receipt"))
    rb_new = sf_rb({**_strip(w_rb.store.get_json_artifact(rb_old)), "completed_id_set_digest": _SHA_B}, "rb_rollback_verifier")
    man_rb["prerequisite_locators"] = [{"slot": s["slot"], "locator": rb_new.to_dict()} if s["slot"] == "rollback_test_receipt" else s for s in man_rb["prerequisite_locators"]]
    w_rb.man_loc = sf_rb(man_rb, "readiness_builder")
    rewire_from_manifest(w_rb.store, sf_rb, S15CheckContext(w_rb.store, w_rb.verifier, True, False, None, None, None, None, None, StdlibParquetLandingCodec(), None), w_rb, recompute_mvr=True)
    _raises("completed_id_set_digest", lambda: verify_stabilization_hour_bucket(store=w_rb.store, bucket_locator=_make_bucket_wide_clk(w_rb, 0, suffix="rb"), cutover_effect_proof_locator=w_rb.cut_proof, signature_verifier=w_rb.verifier, **stab_world.pins))
    end_us = stab_world.end_us
    for suffix, pop_key, frag in (("delay", None, "incident rollback detected"), ("miss-tog", "toggle_event_locator", "incident rollback detected|missing object"), ("miss-drn", "rollback_drain_locator", "incident rollback detected|missing object")):
        s_del = _clone_store(stab_world.store)
        inc_loc = _inc_stub(stab_world, s_del, _iso_us(end_us + 5_000_000), _iso_us(end_us + 10_000_000), suffix, ev_utc=_iso_us(end_us - 5_000_000 if suffix == "delay" else end_us + 1_000_000))
        if pop_key is not None: s_del._blobs.pop(ArtifactLocator.from_dict(s_del.get_json_artifact(inc_loc)[pop_key]).object_ref)
        with pytest.raises(ClosedValidationError, match=frag): verify_stabilization_period_completion(store=s_del, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins)
def test_r12_stab_security_prereq_routing_window_and_interrupted_regressions(s16_keys: dict[str, rbt._Key], s15_base: SimpleNamespace, stab_world: SimpleNamespace) -> None:
    _raises("expected_operator_key_ids", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **{**stab_world.pins, "shadow_operator_key_ids": {"principal:ops-01": s16_keys["upstream"].key_id}}))
    w2 = _clone_world(s15_base); sf2 = lambda d, r: _sign_put(w2.store, w2.keys, w2.reg_loc, d, r); man2 = _strip(w2.store.get_json_artifact(w2.man_loc))
    dec_loc = ArtifactLocator.from_dict(next(s["locator"] for s in man2["prerequisite_locators"] if s["slot"] == "delivery_mode_decision"))
    other_run = sf2({**_strip(w2.store.get_json_artifact(w2.run_loc)), "run_id": "run:other-r2"}, "upstream")
    other_dec = sf2({**_strip(w2.store.get_json_artifact(dec_loc)), "run_context_locator": other_run.to_dict()}, "delivery_decision_owner")
    man2["prerequisite_locators"] = [{"slot": s["slot"], "locator": other_dec.to_dict()} if s["slot"] == "delivery_mode_decision" else s for s in man2["prerequisite_locators"]]
    w2.man_loc = sf2(man2, "readiness_builder")
    rewire_from_manifest(w2.store, sf2, S15CheckContext(w2.store, w2.verifier, True, False, None, None, None, None, None, StdlibParquetLandingCodec(), None), w2, recompute_mvr=True)
    _raises("run_context_locator", lambda: verify_stabilization_hour_bucket(store=w2.store, bucket_locator=_make_bucket_wide_clk(w2, 0, suffix="r2"), cutover_effect_proof_locator=w2.cut_proof, signature_verifier=w2.verifier, **stab_world.pins))
    w3 = _clone_world(s15_base); sf3 = lambda d, r: _sign_put(w3.store, w3.keys, w3.reg_loc, d, r); mutate_feature_flag_bytes(w3.store, sf3, w3)
    ctx3 = sv.make_s16_check_context(store=w3.store, signature_verifier=w3.verifier, require_signed=True, allow_unpinned=False, required_roles=S16_STABILIZATION_ROLE_KEYS, **stab_world.pins)
    cut3, rb3 = ctx3.model(w3.cut_loc, CutoverExecutionResult, label="r3.cut"), ctx3.model(w3.rb_loc, ConsumerDeploymentReadback, label="r3.rb")
    _raises("default_enabled", lambda: app_pkg.verify_s16_readback_evidence(ctx3, cut3, w3.ff_s, rb3, label="r3"))
    end_us, pre_us, s_ok, alt_ts = stab_world.end_us, stab_world.cut_ts_us - 5_000_000, _clone_store(stab_world.store), _iso_us(stab_world.cut_ts_us - 15_000_000)
    alt_cut, alt_proof = clone_alt_cutover_stub(s_ok, lambda d, r: _sign_put(s_ok, s16_keys, stab_world.reg_loc, d, r), stab_world, cut_ts=alt_ts)
    _inc_stub(stab_world, s_ok, _iso_us(pre_us), _iso_us(pre_us + 100_000), "pre-earlier", cut_loc=alt_cut, cut_proof=alt_proof, cut_ts=alt_ts)
    _inc_stub(stab_world, s_ok, _iso_us(end_us + 50_000), _iso_us(end_us + 60_000), "post-unc", ev_utc=_iso_us(end_us + 20_000), unc_ms=10, clk_offset_ms=5)
    _expect(verify_stabilization_period_completion(store=s_ok, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins).bucket_count_verified == 336, "earlier-cutover & post-window exempted")
    s_int = _clone_store(stab_world.store); sf_int, in_ms = lambda d, r: _sign_put(s_int, s16_keys, stab_world.reg_loc, d, r), stab_world.cut_ts_us // 1000 + 5_000_000
    a_loc, _, _ = put_inc_auth_stub(s_int, sf_int, stab_world.run_loc, stab_world.cut_proof, stab_world.cut_loc, stab_world.buckets[1], tag="int", pre_iso=_iso_us(in_ms * 1000 - 5_000), issued_utc=_iso_us(in_ms * 1000 - 2_000), valid_until_utc=_iso_us((in_ms + 60_000) * 1000))
    make_inc_events_stub(sf_int, stab_world.run_loc, stab_world.flag_key, stab_world.routing_target, tog_iso=_iso_us(in_ms * 1000), ack_iso=_iso_us(in_ms * 1000), drn_iso=_iso_us(in_ms * 1000), tag="int", unc_ms=0, tog_ms=in_ms, ack_ms=in_ms, drn_ms=in_ms, auth_loc=a_loc)
    _raises("incident rollback detected in store", lambda: verify_stabilization_period_completion(store=s_int, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
def _tamper_r13_prereq(s15_base: SimpleNamespace, mode: str) -> SimpleNamespace:
    w = _clone_world(s15_base)
    sf, ctx = lambda d, r: _sign_put(w.store, w.keys, w.reg_loc, d, r), S15CheckContext(w.store, w.verifier, True, False, None, None, None, None, None, StdlibParquetLandingCodec(), None)
    man = _strip(w.store.get_json_artifact(w.man_loc))
    if mode == "7b_recompute":
        c7_old = ArtifactLocator.from_dict(next(s["locator"] for s in man["prerequisite_locators"] if s["slot"] == "certification_7b"))
        c7 = _strip(w.store.get_json_artifact(c7_old))
        c7["candidate_execution"] = {**c7["candidate_execution"], "normalized_fact_set_digest": _SHA_B}
        c7_new = sf(c7, "certification_7b_record")
        w.trn_loc = sf({**_strip(w.store.get_json_artifact(w.trn_loc)), "certification_7b_locator": c7_new.to_dict()}, "certification_transition_authority")
        w.cert_loc = sf({**_strip(w.store.get_json_artifact(w.cert_loc)), "transition_locator": w.trn_loc.to_dict()}, "certification_transition_authority")
        w.head_loc = sf({**_strip(w.store.get_json_artifact(w.head_loc)), "transition_locator": w.trn_loc.to_dict(), "certificate_locator": w.cert_loc.to_dict()}, "certification_head_service")
        man["live_certification_head_locator"] = w.head_loc.to_dict()
        rep = {"certification_7b": c7_new.to_dict(), "live_certification_transition": w.trn_loc.to_dict(), "live_certification_certificate": w.cert_loc.to_dict()}
        man["prerequisite_locators"] = [{"slot": s["slot"], "locator": rep.get(s["slot"], s["locator"])} for s in man["prerequisite_locators"]]
    elif mode in ("git_parent", "merge_ev"):
        rel = _strip(w.store.get_json_artifact(w.seam_loc))
        pec = [{**rel["parent_edge_chain"][0], "child_commit_object_ref": w.store.put_bytes(b"bad-commit")}, *rel["parent_edge_chain"][1:]]
        rel = {**rel, "parent_edge_chain": pec, "parent_edge_chain_digest": jcs_sha256(pec)} if mode == "git_parent" else {**rel, "pr_number": int(rel["pr_number"]) + 1}
        w.seam_loc = sf(rel, "protected_release_verifier")
        sp_old = ArtifactLocator.from_dict(next(s["locator"] for s in man["prerequisite_locators"] if s["slot"] == "seam_parity"))
        sp_new = sf({**_strip(w.store.get_json_artifact(sp_old)), "legacy_seam_release_locator": w.seam_loc.to_dict(), "legacy_seam_release_digest": w.seam_loc.content_digest}, "upstream")
        man["prerequisite_locators"] = [{"slot": s["slot"], "locator": sp_new.to_dict()} if s["slot"] == "seam_parity" else s for s in man["prerequisite_locators"]]
        tt = MigrationManifest.from_dict(w.store.get_json_artifact(w.man_loc), require_signed=True).tripartite_target
        new_tt = TripartiteTarget(replace(tt.legacy_side, legacy_seam_release_locator=w.seam_loc), tt.canonical_side, tt.consumer_side, "")
        man["tripartite_target"], w.cut_core["tripartite_cutover_digest"] = new_tt.to_dict(), new_tt.tripartite_digest
    if mode == "shadow_dep": rewire_dep_slot(w.store, sf, w, {"deployed_release_id": "rel:r13-alt"})
    else: w.man_loc = sf(man, "readiness_builder")
    rewire_from_manifest(w.store, sf, ctx, w, recompute_mvr=True)
    return w
def test_r13_7b_git_parent_shadow_dep_and_auth_exemption_regressions(s15_base: SimpleNamespace, stab_world: SimpleNamespace) -> None:
    for mode, frag in (("7b_recompute", "set digest differs"), ("git_parent", "raw_git_commit"), ("merge_ev", "pr_number"), ("shadow_dep", "deployment_config_result_locator")):
        w = _tamper_r13_prereq(s15_base, mode)
        _raises(frag, lambda w_=w, m_=mode: verify_stabilization_hour_bucket(store=w_.store, bucket_locator=_make_bucket_wide_clk(w_, 0, suffix=m_), cutover_effect_proof_locator=w_.cut_proof, signature_verifier=w_.verifier, **stab_world.pins))
    s_bad_auth, end_us = _clone_store(stab_world.store), stab_world.end_us
    sf_ba = lambda d, r: _sign_put(s_bad_auth, stab_world.keys, stab_world.reg_loc, d, r)
    a_loc, _, _ = put_inc_auth_stub(s_bad_auth, sf_ba, stab_world.run_loc, stab_world.cut_proof, stab_world.cut_loc, stab_world.buckets[1], tag="post-miss", pre_iso=_iso_us(end_us + 5_000), issued_utc=_iso_us(end_us + 10_000), valid_until_utc=_iso_us(end_us + 120_000))
    make_inc_events_stub(sf_ba, stab_world.run_loc, stab_world.flag_key, stab_world.routing_target, tog_iso=_iso_us(end_us + 20_000), ack_iso=_iso_us(end_us + 30_000), drn_iso=_iso_us(end_us + 40_000), tag="post-miss", unc_ms=0, tog_ms=(end_us + 20_000) // 1000, ack_ms=(end_us + 30_000) // 1000, drn_ms=(end_us + 40_000) // 1000, auth_loc=a_loc)
    s_bad_auth._blobs.pop(a_loc.object_ref)
    _raises("missing object", lambda: verify_stabilization_period_completion(store=s_bad_auth, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    s_mis = _clone_store(stab_world.store)
    after_ok = _inc_stub(stab_world, s_mis, _iso_us(end_us + 3_600_000_000), _iso_us(end_us + 3_601_000_000), "mis")
    sf_m = lambda d, r: _sign_put(s_mis, stab_world.keys, stab_world.reg_loc, d, r)
    other_obs = sf_m({**s_mis.get_json_artifact(after_ok), "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", "other-obs").to_dict()}, "rollback_executor")
    ep_k = [ArtifactLocator.from_digest(EffectProof.SCHEMA, r.removeprefix("cell-object:")) for r in s_mis.iter_object_refs() if s_mis.get_bytes(r).startswith(b'{"$schema":"smart_ads/effect_proof/v1"')]
    m_ep = next(s_mis.get_json_artifact(l) for l in ep_k if s_mis.get_json_artifact(l)["action_result_locator"]["object_ref"] == after_ok.object_ref)
    m_ex = sf_m({**s_mis.get_json_artifact(ArtifactLocator.from_dict(m_ep["execution_locator"])), "action_result_locator": other_obs.to_dict()}, "rollback_executor")
    m_cn = sf_m({**s_mis.get_json_artifact(ArtifactLocator.from_dict(m_ep["consumption_locator"])), "execution_locator": m_ex.to_dict()}, "consumption_ledger")
    sf_m({**m_ep, "execution_locator": m_ex.to_dict(), "consumption_locator": m_cn.to_dict(), "action_result_locator": other_obs.to_dict()}, "readiness_builder")
    _raises("migration_run_context_locator", lambda: verify_stabilization_period_completion(store=s_mis, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(other_obs,), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
def test_r13_7b_algo_inc_auth_and_checkpoint_regressions(stab_world: SimpleNamespace) -> None:
    _raises("cert_7b_algorithm_digests: required", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **{**stab_world.pins, "cert_7b_algorithm_digests": None}))
    _raises("projection_algorithm_digest", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **{**stab_world.pins, "cert_7b_algorithm_digests": {"candidate": _SHA_B, "reference": _SHA_B}}))
    _raises("incident_role_key_ids: required", lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "incident_role_key_ids": None}))
    for fn_c, fr in ((lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "retention_role_key_ids": None}), "retention_role_key_ids: required"), (lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "retention_root_set_head_locator": None}), "retention_root_set_head_locator: required")): _raises(fr, fn_c)
    end_us, s_early = stab_world.end_us, _clone_store(stab_world.store)
    _raises("precedes completion/window", lambda: verify_stabilization_period_completion(store=s_early, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_early, (), issued_at_utc=_iso_us(end_us - 1_000, secs=False))))
    _raises("role_key_ids['retention_root_set_service']", lambda: verify_stabilization_period_completion(store=s_early, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_early, (), head_signer="stabilization_verifier")))
    _raises("role_key_ids['retention_authority']", lambda: verify_stabilization_period_completion(store=s_early, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_early, (), root_signer="stabilization_verifier")))
    s_bad_ex = _clone_store(stab_world.store)
    sf_ex = lambda d, r: _sign_put(s_bad_ex, stab_world.keys, stab_world.reg_loc, d, r)
    res_ex = _inc_stub(stab_world, s_bad_ex, _iso_us(end_us + 3_600_000_000), _iso_us(end_us + 3_601_000_000), "bad-pred")
    tog_ex = s_bad_ex.get_json_artifact(ArtifactLocator.from_dict(s_bad_ex.get_json_artifact(res_ex)["toggle_event_locator"]))
    bad_a = sf_ex({**_strip(s_bad_ex.get_json_artifact(ArtifactLocator.from_dict(tog_ex["authorization_locator"]))), "predecessor_locators": []}, "incident_rollback_authorizer")
    sf_ex({**_strip(tog_ex), "authorization_locator": bad_a.to_dict()}, "toggle_executor")
    _raises("predecessor_locators: missing exact", lambda: verify_stabilization_period_completion(store=s_bad_ex, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_bad_ex, ())))
def test_r15_inc_exemption_ep_and_7b_native_regressions(stab_world: SimpleNamespace, s16_keys: dict[str, rbt._Key]) -> None:
    end_us, s_noep = stab_world.end_us, _clone_store(stab_world.store)
    no_ep = _inc_stub(stab_world, s_noep, _iso_us(end_us + 3_600_000_000), _iso_us(end_us + 3_601_000_000), "no-ep", omit_ep=True)
    for obs, kw in (((no_ep,), _comp_kw(stab_world, s_noep, (no_ep,))), ((), stab_world.comp_pins)): _raises("incomplete incident rollback result missing EffectProof", lambda o=obs, k=kw: verify_stabilization_period_completion(store=s_noep, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=o, signature_verifier=stab_world.verifier, **k))
    s_ba, alt_ts = _clone_store(stab_world.store), _iso_us(stab_world.cut_ts_us - 15_000_000)
    alt_c, alt_p = clone_alt_cutover_stub(s_ba, lambda d, r: _sign_put(s_ba, s16_keys, stab_world.reg_loc, d, r), stab_world, cut_ts=alt_ts)
    _inc_stub(stab_world, s_ba, _iso_us(stab_world.cut_ts_us - 5_000_000), _iso_us(stab_world.cut_ts_us - 4_900_000), "pair", cut_loc=alt_c, cut_proof=stab_world.cut_proof, cut_ts=alt_ts)
    _raises("earlier cutover cannot reuse current cutover proof", lambda: verify_stabilization_period_completion(store=s_ba, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    ctx9 = sv.make_s16_check_context(store=s_ba, signature_verifier=stab_world.verifier, require_signed=True, allow_unpinned=False, required_roles=S16_STABILIZATION_ROLE_KEYS, **stab_world.pins)
    ecut_m = sv.CutoverExecutionResult.from_dict(s_ba.get_json_artifact(alt_c))
    _raises("r16.auth.migration_run_context_locator", lambda: sv._verify_auth_cutover_link(ctx9, SimpleNamespace(**{**{nm: getattr(ecut_m, nm) for nm in (*sv._BUCKET_IDENTITY_FIELDS, "consumer_repository", "consumer_commit_sha")}, "migration_run_context_locator": _loc("smart_ads/migration_run_context/v1", "other-run"), "cutover_execution_result_locator": alt_c, "cutover_effect_proof_locator": alt_p, "cutover_execution_result_digest": alt_c.content_digest}), 10**16, SimpleNamespace(lower_us=10**16), (sv.CutoverExecutionResult.from_dict(stab_world.store.get_json_artifact(stab_world.cut_loc)), stab_world.cut_loc, stab_world.cut_proof), label="r16"))
    s_ev = _clone_store(stab_world.store); sf_ev = lambda d, r: _sign_put(s_ev, s16_keys, stab_world.reg_loc, d, r)
    a_ev, _, _ = put_inc_auth_stub(s_ev, sf_ev, stab_world.run_loc, stab_world.cut_proof, stab_world.cut_loc, stab_world.buckets[1], tag="ev-noep", pre_iso=_iso_us(end_us + 5_000), issued_utc=_iso_us(end_us + 10_000), valid_until_utc=_iso_us(end_us + 120_000))
    make_inc_events_stub(sf_ev, stab_world.run_loc, stab_world.flag_key, stab_world.routing_target, tog_iso=_iso_us(end_us + 20_000), ack_iso=_iso_us(end_us + 30_000), drn_iso=_iso_us(end_us + 40_000), tag="ev-noep", unc_ms=0, tog_ms=(end_us + 20_000) // 1000, ack_ms=(end_us + 30_000) // 1000, drn_ms=(end_us + 40_000) // 1000, auth_loc=a_ev)
    _raises("incomplete incident rollback event missing EffectProof", lambda: verify_stabilization_period_completion(store=s_ev, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    r_inc = _inc_stub(stab_world, s_rc := _clone_store(stab_world.store), _iso_us(end_us + 3_600_000_000), _iso_us(end_us + 3_601_000_000), "r15-rcpt")
    rd = s_rc.get_json_artifact(r_inc)
    r_ep = next(ArtifactLocator.from_digest(EffectProof.SCHEMA, r.removeprefix("cell-object:")) for r in s_rc.iter_object_refs() if (b := s_rc.get_bytes(r)).startswith(b'{"$schema":"smart_ads/effect_proof/v1"') and r_inc.content_digest.encode() in b)
    rcpt_clk, qe = _make_clk(s_rc, s16_keys, stab_world.reg_loc, "r15-rcpt-clk", end_us + 3_602_000_000, unc_ms=0), [{"query_id": "q0", "dispatch_epoch_ms": 1, "completion_epoch_ms": 2, "route": "gateway", "latency_ms": 1, "status": "ok", "observed_flag_enabled": True, "boundary_member": False}]
    ql_l = _sign_put(s_rc, s16_keys, stab_world.reg_loc, {"$schema": "smart_ads/rollback_query_log/v1", "migration_run_context_locator": stab_world.run_loc.to_dict(), "rollback_mode": "incident_rollback", "toggle_event_locator": rd["toggle_event_locator"], "entries": qe, "log_captured_at_utc": _iso_us(end_us + 3_602_000_000), "clock_attestation_locator": rcpt_clk.to_dict(), "log_entries_digest": rbt.jcs_sha256(qe)}, "rollback_verifier")
    rcpt_d = {"$schema": IncidentRollbackReceipt.SCHEMA, "incident_rollback_receipt_id": "rcpt:noep", "migration_run_context_locator": stab_world.run_loc.to_dict(), "cutover_effect_proof_locator": stab_world.cut_proof.to_dict(), "cutover_execution_result_locator": stab_world.cut_loc.to_dict(), "cutover_execution_result_digest": stab_world.cut_loc.content_digest, "tripartite_cutover_digest": stab_world.tri_digest, "effective_cutover_at_utc": stab_world.cut_ts, "disqualifying_evidence_locators": rd["disqualifying_evidence_locators"], "rollback_prestate_locator": rd["rollback_prestate_locator"], "rollback_toggle_event_locator": rd["toggle_event_locator"], "feature_flag_ack_locator": rd["feature_flag_ack_locator"], "rollback_drain_locator": rd["rollback_drain_locator"], "feature_flag_readback_locator": rd["feature_flag_readback_locator"], "rollback_query_log_locator": ql_l.to_dict(), "incident_rollback_result_locator": r_inc.to_dict(), "incident_rollback_effect_proof_locator": r_ep.to_dict(), "final_legacy_readback_locator": stab_world.rb_loc.to_dict(), "final_legacy_readback_digest": stab_world.rb_loc.content_digest, "gateway_id_set_digest": _SHA_B, "transition_probe_id_set_digest": _SHA_B, "legacy_id_set_digest": _SHA_B, "injected_id_set_digest": _SHA_B, "completed_id_set_digest": _SHA_B, "gateway_success_count": 1, "legacy_success_count": 1, "transition_probe_count": 1, "transition_duration_ms": 100, "final_flag_enabled": False, "write_plane_and_ibvi_ads_preserved": True, "missing_count": 0, "duplicate_count": 0, "disallowed_route_count": 0, "error_count": 0, "effective_legacy_path_transition_at_utc": rd["effective_legacy_path_transition_at_utc"], "completed_at_utc": _iso_us(end_us + 3_602_000_000), "clock_attestation_locator": rcpt_clk.to_dict()}
    rcpt_ok = _sign_put(s_rc, s16_keys, stab_world.reg_loc, rcpt_d, "rollback_verifier")
    _expect(all(verify_stabilization_period_completion(store=s_rc, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=o, signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_rc, o)).bucket_count_verified == 336 for o in ((), (rcpt_ok,))), "out-of-window receipt passes")
    u_comp = verify_stabilization_period_completion(store=s_rc, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(rcpt_ok,), signature_verifier=stab_world.verifier, allow_unpinned=True, **{**_comp_kw(stab_world, s_rc, (rcpt_ok,)), "incident_role_key_ids": None})
    _expect(u_comp.bucket_count_verified == 336 and u_comp.role_keys_pinned is False, "unpinned None inc reports unpinned")
    s_ep_b = _clone_store(s_rc)
    bad_ep = _sign_put(s_ep_b, s16_keys, stab_world.reg_loc, s_ep_b.get_json_artifact(r_ep), "upstream")
    r_eb = _sign_put(s_ep_b, s16_keys, stab_world.reg_loc, {**rcpt_d, "incident_rollback_effect_proof_locator": bad_ep.to_dict()}, "rollback_verifier")
    _raises("role_key_ids['readiness_builder']", lambda: verify_stabilization_period_completion(store=s_ep_b, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(r_eb,), signature_verifier=stab_world.verifier, allow_unpinned=True, **{**_comp_kw(stab_world, s_ep_b, (r_eb,)), "incident_role_key_ids": None}))
    rcpt_early = _sign_put(s_rc, s16_keys, stab_world.reg_loc, {**rcpt_d, "completed_at_utc": rd["completed_at_utc"], "clock_attestation_locator": rd["clock_attestation_locator"]}, "rollback_verifier")
    _raises("precedes result completion or effect proof", lambda: verify_stabilization_period_completion(store=s_rc, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(rcpt_early,), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_rc, (rcpt_early,))))
    s_rc._blobs.pop(rcpt_early.object_ref)
    rcpt = _sign_put(s_rc, s16_keys, stab_world.reg_loc, {**rcpt_d, "incident_rollback_effect_proof_locator": stab_world.cut_proof.to_dict()}, "rollback_verifier")
    _raises("smart_ads/incident_rollback_result/v1", lambda: verify_stabilization_period_completion(store=s_rc, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(rcpt,), signature_verifier=stab_world.verifier, **_comp_kw(stab_world, s_rc, (rcpt,))))
    rmv = __import__("smart_ads.application.readiness_manifest_verification", fromlist=["_load_7b_evidence"])
    ctx_m = sv.make_s16_check_context(store=stab_world.store, signature_verifier=stab_world.verifier, require_signed=True, allow_unpinned=False, required_roles=S16_STABILIZATION_ROLE_KEYS, **stab_world.pins)
    np_dom = __import__("smart_ads.contracts", fromlist=["ADR_P1_DOMAIN_PREFIXES"]).ADR_P1_DOMAIN_PREFIXES["smart_ads/native_request_projection/v1"]
    c7_b = _strip(stab_world.store.get_json_artifact(ArtifactLocator.from_dict(next(s["locator"] for s in stab_world.store.get_json_artifact(stab_world.man_loc)["prerequisite_locators"] if s["slot"] == "certification_7b"))))
    res_locs = tuple(ArtifactLocator.from_dict(stab_world.store.get_json_artifact(ArtifactLocator.from_dict(c7_b[k]["effect_proof_locator"]))["action_result_locator"]) for k in ("candidate_execution", "reference_execution"))
    for bad_role, frag in (("clock", "signer mismatch"), ("reference_execution", "signer mismatch"), ("tamper", "Ed25519")):
        k9 = s16_keys["candidate_execution" if bad_role == "tamper" else bad_role]
        np = gov_p1.sign_envelope({**_strip(c7_b["candidate_execution"]["native_request_projection"]), "integrity": P1Integrity(k9.key_id, stab_world.reg_loc).to_dict()}, np_dom, k9.pem)
        if bad_role == "tamper": np["integrity"]["signature_base64"] = "A" * 86 + "=="
        c7_m = {**c7_b, "candidate_execution": {**c7_b["candidate_execution"], "native_request_projection": np, "native_request_digest": rbt.jcs_sha256(np)}}
        _raises(frag, lambda d=c7_m: rmv._load_7b_evidence(ctx_m, __import__("smart_ads.reconciliation.bundle_record", fromlist=["Certification7BRecord"]).Certification7BRecord.from_dict(d, require_signed=False), res_locs))
def test_r19_seam_blob_and_routing_analyzer_port(stab_world: SimpleNamespace, s16_keys: dict[str, rbt._Key]) -> None:
    s_ns, seam_ref = _clone_store(stab_world.store), f"cell-object:{stab_world.store.get_json_artifact(stab_world.seam_loc)['seam_git_artifact']['file_content_sha256']}"
    s_ns._blobs.pop(seam_ref)
    _raises("missing object", lambda: verify_stabilization_hour_bucket(store=s_ns, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **stab_world.pins))
    ra_mod = __import__("smart_ads.adapters.consumer.routing_analyzer", fromlist=["Cpython312AstConsumerRoutingAnalyzer", "sys"])
    analysis = ra_mod.Cpython312AstConsumerRoutingAnalyzer().analyze_consumer_routing(adapter_bytes=stab_world.store.get_bytes(stab_world.rb_s.live_adapter_object_ref), feature_flag_bytes=stab_world.store.get_bytes(stab_world.rb_s.live_feature_flag_object_ref), contract=stab_world.ff_s)
    stub = type("_StubRA", (), {"analyze_consumer_routing": lambda self, **kw: analysis})()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(ra_mod.sys, "version_info", (3, 13, 0, "final", 0))
        for fn in (lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **stab_world.pins), lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins)): _raises("CPython 3.12", fn)
        _expect(verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, routing_analyzer=stub, **stab_world.pins).slo_ok and verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, routing_analyzer=stub, **stab_world.comp_pins).bucket_count_verified == 336, "3.13 custom analyzer")
    for fn_call in (lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, routing_analyzer="bad", **stab_world.pins), lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, routing_analyzer="bad", **stab_world.comp_pins)): _raises("ConsumerRoutingAnalyzerPort", fn_call)  # type: ignore[arg-type]
    ret, RetHead = __import__("smart_ads.application.retention_service", fromlist=["compute_retention_reachability_graph"]), __import__("smart_ads.contracts.retention", fromlist=["RetentionRootAdmissionProof", "RetentionRootSetHead"])
    adm_p = next(ArtifactLocator.from_digest(RetHead.RetentionRootAdmissionProof.SCHEMA, r.removeprefix("cell-object:")) for r in stab_world.store.iter_object_refs() if (b := stab_world.store.get_bytes(r)).startswith(b'{"$schema":"smart_ads/retention_root_admission_proof/v1"') and stab_world.ret_head.object_ref.encode() in b)
    pinned_refs = ret.compute_retention_reachability_graph((adm_p,), store=stab_world.store, parquet_codec=StdlibParquetLandingCodec()).reachable_object_refs
    _expect(seam_ref in pinned_refs and stab_world.comp_loc.object_ref in pinned_refs, "head pins seam & comp")
    pin_st = InMemoryCellObjectStore(); pin_st._blobs.update({ref: stab_world.store.get_bytes(ref) for ref in pinned_refs})
    _expect(verify_stabilization_hour_bucket(store=pin_st, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, signature_verifier=stab_world.verifier, **stab_world.pins).role_keys_pinned and verify_stabilization_period_completion(store=pin_st, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins).role_keys_pinned, "pinned-only S16 replay")
    s_incp = _clone_store(stab_world.store)
    i_res = _inc_stub(stab_world, s_incp, _iso_us(stab_world.end_us + 3_600_000_000), _iso_us(stab_world.end_us + 3_601_000_000), "r22-pin")
    i_ep = next(ArtifactLocator.from_digest(EffectProof.SCHEMA, r.removeprefix("cell-object:")) for r in s_incp.iter_object_refs() if (b := s_incp.get_bytes(r)).startswith(b'{"$schema":"smart_ads/effect_proof/v1"') and i_res.content_digest.encode() in b)
    rh_i, _ = make_completion_retention_head(s_incp, lambda d, r: _sign_put(s_incp, stab_world.keys, stab_world.reg_loc, d, r), stab_world.keys, stab_world.reg_loc, cell_ref="cell:r22-i", run_loc=stab_world.run_loc, comp_loc=stab_world.comp_loc, issued_at_utc=stab_world.end_utc, observed=sort_artifact_locators((i_res, i_ep)), tag="r22-i")
    adm_pi = next(ArtifactLocator.from_digest(RetHead.RetentionRootAdmissionProof.SCHEMA, r.removeprefix("cell-object:")) for r in s_incp.iter_object_refs() if (b := s_incp.get_bytes(r)).startswith(b'{"$schema":"smart_ads/retention_root_admission_proof/v1"') and rh_i.object_ref.encode() in b)
    irefs = ret.compute_retention_reachability_graph((adm_pi,), store=s_incp, parquet_codec=StdlibParquetLandingCodec()).reachable_object_refs
    pin_i = InMemoryCellObjectStore(); pin_i._blobs.update({ref: s_incp.get_bytes(ref) for ref in irefs})
    _expect(verify_stabilization_period_completion(store=pin_i, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(i_res, i_ep), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "retention_root_set_head_locator": rh_i}).role_keys_pinned, "nonempty inc pinned replay")
    _raises("not pinned under live same-run RetentionRoot", lambda: verify_stabilization_period_completion(store=s_incp, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(i_res, i_ep), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    _raises("verifier_build_digest", lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "expected_gate4_verifier_identity": replace(stab_world.pins["expected_gate4_verifier_identity"], verifier_build_digest=_SHA_B)}))
    _raises("binary_digest", lambda: verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "expected_validator_identity": replace(stab_world.pins["expected_validator_identity"], binary_digest=_SHA_B)}))
    drop_r, _ = ret.build_retention_root(root_id="root:r29-drop", cell_ref="cell:cell-01", migration_run_context_locator=stab_world.run_loc, target_artifact_locator=i_res, created_at_utc=stab_world.end_utc, store=s_incp, integrity=P1Integrity(s16_keys["retention_authority"].key_id, stab_world.reg_loc))
    dr_l = _sign_put(s_incp, s16_keys, stab_world.reg_loc, drop_r.to_dict(), "retention_authority")
    p_drop = _sign_put(s_incp, s16_keys, stab_world.reg_loc, RetHead.RetentionRootSetHead("head:r29:p1", "cell:cell-01", 1, (dr_l,), stab_world.ret_gen, stab_world.end_utc).to_dict(), "retention_root_set_service")
    _raises("released before completion", lambda: verify_stabilization_period_completion(store=s_incp, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "retention_root_set_head_locator": make_completion_retention_head(s_incp, lambda d, r: _sign_put(s_incp, s16_keys, stab_world.reg_loc, d, r), s16_keys, stab_world.reg_loc, run_loc=stab_world.run_loc, comp_loc=stab_world.comp_loc, issued_at_utc=stab_world.end_utc, pred_loc=p_drop, epoch=2, tag="r29-d")[0]}))
    h_rot, rk = SimpleNamespace(verify_p1_envelope_signature=stab_world.verifier.verify_p1_envelope_signature, is_authenticated_historical_role_key=lambda integ, role: role == "consumption_ledger" and integ is not None and integ.key_id == s16_keys["consumption_ledger"].key_id), "key:ed25519:" + "9" * 64
    _expect(verify_stabilization_period_completion(store=stab_world.store, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=h_rot, **{**stab_world.comp_pins, "role_key_ids": {**stab_world.roles, "consumption_ledger": rk}, "rollback_role_key_ids": {**stab_world.pins["rollback_role_key_ids"], "consumption_ledger": rk}, "shadow_effect_key_ids": {**stab_world.pins["shadow_effect_key_ids"], "consumption": rk}}).role_keys_pinned, "consumption_ledger historical rotation passes")
def test_r21_store_port_entry_and_inc_only_exec_pin(stab_world: SimpleNamespace, s16_keys: dict[str, rbt._Key]) -> None:
    reads, base = [0], stab_world.store
    def _rd(*_a: Any, **_k: Any) -> Any: reads[0] += 1; return {}
    no_enum = type("_NoEnum", (), {"put_bytes": base.put_bytes, "get_bytes": _rd, "has_object": base.has_object, "put_json_artifact": base.put_json_artifact, "get_json_artifact": _rd})()
    _raises("EnumerableCellObjectStorePort", lambda: verify_stabilization_period_completion(store=no_enum, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))  # type: ignore[arg-type]
    _expect(reads[0] == 0, "entry port check must precede all reads")
    end_us = stab_world.end_us
    r_inc = _inc_stub(stab_world, s_d := _clone_store(base), _iso_us(end_us + 3_600_000_000), _iso_us(end_us + 3_601_000_000), "r21-ex")
    ep_l = next(ArtifactLocator.from_digest(EffectProof.SCHEMA, r.removeprefix("cell-object:")) for r in s_d.iter_object_refs() if (b := s_d.get_bytes(r)).startswith(b'{"$schema":"smart_ads/effect_proof/v1"') and r_inc.content_digest.encode() in b)
    ep_d = s_d.get_json_artifact(ep_l)
    ex_b = _sign_put(s_d, s16_keys, stab_world.reg_loc, s_d.get_json_artifact(ArtifactLocator.from_dict(ep_d["execution_locator"])), "upstream")
    cn_b = _sign_put(s_d, s16_keys, stab_world.reg_loc, {**s_d.get_json_artifact(ArtifactLocator.from_dict(ep_d["consumption_locator"])), "execution_locator": ex_b.to_dict()}, "consumption_ledger")
    ep_b = _sign_put(s_d, s16_keys, stab_world.reg_loc, {**ep_d, "execution_locator": ex_b.to_dict(), "consumption_locator": cn_b.to_dict()}, "readiness_builder")
    rd = s_d.get_json_artifact(r_inc); clk_r = _make_clk(s_d, s16_keys, stab_world.reg_loc, "r21-rcpt", end_us + 3_602_000_000, unc_ms=0)
    rc_d = {"$schema": IncidentRollbackReceipt.SCHEMA, "incident_rollback_receipt_id": "rcpt:r21", "migration_run_context_locator": stab_world.run_loc.to_dict(), "cutover_effect_proof_locator": stab_world.cut_proof.to_dict(), "cutover_execution_result_locator": stab_world.cut_loc.to_dict(), "cutover_execution_result_digest": stab_world.cut_loc.content_digest, "tripartite_cutover_digest": stab_world.tri_digest, "effective_cutover_at_utc": stab_world.cut_ts, "disqualifying_evidence_locators": rd["disqualifying_evidence_locators"], "rollback_prestate_locator": rd["rollback_prestate_locator"], "rollback_toggle_event_locator": rd["toggle_event_locator"], "feature_flag_ack_locator": rd["feature_flag_ack_locator"], "rollback_drain_locator": rd["rollback_drain_locator"], "feature_flag_readback_locator": rd["feature_flag_readback_locator"], "rollback_query_log_locator": _loc("smart_ads/rollback_query_log/v1", "ql").to_dict(), "incident_rollback_result_locator": r_inc.to_dict(), "incident_rollback_effect_proof_locator": ep_b.to_dict(), "final_legacy_readback_locator": stab_world.rb_loc.to_dict(), "final_legacy_readback_digest": stab_world.rb_loc.content_digest, "gateway_id_set_digest": _SHA_B, "transition_probe_id_set_digest": _SHA_B, "legacy_id_set_digest": _SHA_B, "injected_id_set_digest": _SHA_B, "completed_id_set_digest": _SHA_B, "gateway_success_count": 1, "legacy_success_count": 1, "transition_probe_count": 1, "transition_duration_ms": 100, "final_flag_enabled": False, "write_plane_and_ibvi_ads_preserved": True, "missing_count": 0, "duplicate_count": 0, "disallowed_route_count": 0, "error_count": 0, "effective_legacy_path_transition_at_utc": rd["effective_legacy_path_transition_at_utc"], "completed_at_utc": _iso_us(end_us + 3_602_000_000), "clock_attestation_locator": clk_r.to_dict()}
    r_bad = _sign_put(s_d, s16_keys, stab_world.reg_loc, rc_d, "rollback_verifier")
    _raises("incident_role_key_ids['rollback_executor']", lambda: verify_stabilization_period_completion(store=s_d, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(r_bad,), signature_verifier=stab_world.verifier, allow_unpinned=True, **{**stab_world.comp_pins, "role_key_ids": None}))
    for pop_ev, frag in ((("tog", "ack", "rbk"), "missing object"), (("tog", "ack", "drn"), "missing object"), (("ack", "rbk"), "incident rollback detected in store")):
        s_ev = _clone_store(base); in_ms = stab_world.cut_ts_us // 1000 + 5_000_000
        a_l, _, _ = put_inc_auth_stub(s_ev, lambda d, r: _sign_put(s_ev, s16_keys, stab_world.reg_loc, d, r), stab_world.run_loc, stab_world.cut_proof, stab_world.cut_loc, stab_world.buckets[1], tag="r23-ev", pre_iso=_iso_us(in_ms * 1000 - 5_000), issued_utc=_iso_us(in_ms * 1000 - 2_000), valid_until_utc=_iso_us((in_ms + 60_000) * 1000))
        evs = make_inc_events_stub(lambda d, r: _sign_put(s_ev, s16_keys, stab_world.reg_loc, d, r), stab_world.run_loc, stab_world.flag_key, stab_world.routing_target, tog_iso=_iso_us(in_ms * 1000), ack_iso=_iso_us(in_ms * 1000), drn_iso=_iso_us(in_ms * 1000), tag="r23-ev", unc_ms=0, tog_ms=in_ms, ack_ms=in_ms, drn_ms=in_ms, auth_loc=a_l)
        for pk in pop_ev: s_ev._blobs.pop(evs[pk].object_ref)
        _raises(frag, lambda st_=s_ev: verify_stabilization_period_completion(store=st_, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    s_non_str = _clone_store(base); s_non_str.put_bytes(canonicalize_jcs({"$schema": ["list-schema"], "nested": {"$schema": "smart_ads/rollback_drain_record/v1"}}))
    _expect(verify_stabilization_period_completion(store=s_non_str, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins).bucket_count_verified == 336, "non-str schema JSON ignored")
    v_hclk = SimpleNamespace(verify_p1_envelope_signature=stab_world.verifier.verify_p1_envelope_signature, is_authenticated_historical_role_key=lambda integ, role: role == "clock" and integ is not None and integ.key_id == s16_keys["clock"].key_id)
    _raises("expected_clock_key_id", lambda: verify_stabilization_hour_bucket(store=stab_world.store, bucket_locator=stab_world.buckets[0], cutover_effect_proof_locator=stab_world.cut_proof, clock=None, require_signed=False, allow_unpinned=True, signature_verifier=v_hclk, **{**stab_world.pins, "expected_clock_key_id": "key:ed25519:" + "0" * 64}))  # type: ignore[arg-type]
    s_bare = _clone_store(base); rh_bare, _ = make_completion_retention_head(s_bare, lambda d, r: _sign_put(s_bare, s16_keys, stab_world.reg_loc, d, r), s16_keys, stab_world.reg_loc, cell_ref="cell:r30-bare", run_loc=stab_world.run_loc, comp_loc=stab_world.comp_loc, issued_at_utc=stab_world.end_utc, tag="r30-bare", emit_proof=False)
    _raises("missing verified committed CAS admission/release proof", lambda: verify_stabilization_period_completion(store=s_bare, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "retention_root_set_head_locator": rh_bare}))
    s_id = _clone_store(base); a_s16 = next(s_id.get_json_artifact(ArtifactLocator.from_dict(s_id.get_json_artifact(ArtifactLocator.from_dict(s_id.get_json_artifact(ArtifactLocator.from_digest("smart_ads/retention_root_admission_proof/v1", r.removeprefix("cell-object:")))["effect_proof_locator"]))["reservation_locator"])) for r in s_id.iter_object_refs() if (b := s_id.get_bytes(r)).startswith(b'{"$schema":"smart_ads/retention_root_admission_proof/v1"') and stab_world.ret_head.object_ref.encode() in b)
    _sign_put(s_id, s16_keys, stab_world.reg_loc, {**_strip(a_s16), "reservation_status": "in_doubt", "in_doubt_reason": "ambiguous_external_effect"}, "reservation_service"); _raises("quarantined in_doubt", lambda: verify_stabilization_period_completion(store=s_id, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    s_stale = _clone_store(base); make_completion_retention_head(s_stale, lambda d, r: _sign_put(s_stale, s16_keys, stab_world.reg_loc, d, r), s16_keys, stab_world.reg_loc, cell_ref="cell:cell-01", run_loc=stab_world.run_loc, comp_loc=stab_world.comp_loc, issued_at_utc=stab_world.end_utc, pred_loc=stab_world.ret_head, epoch=2, comp_root_loc=stab_world.comp_root, observed=(stab_world.buckets[0],), tag="r30-adv")
    _raises("stale or forked vs authoritative committed head", lambda: verify_stabilization_period_completion(store=s_stale, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), signature_verifier=stab_world.verifier, **stab_world.comp_pins))
    s_lfork = _clone_store(base); rh2, _ = make_completion_retention_head(s_lfork, lambda d, r: _sign_put(s_lfork, s16_keys, stab_world.reg_loc, d, r), s16_keys, stab_world.reg_loc, cell_ref="cell:cell-01", run_loc=stab_world.run_loc, comp_loc=stab_world.comp_loc, issued_at_utc=stab_world.end_utc, pred_loc=stab_world.ret_head, epoch=2, comp_root_loc=stab_world.comp_root, observed=(stab_world.buckets[0],), tag="r31-adv")
    make_completion_retention_head(s_lfork, lambda d, r: _sign_put(s_lfork, s16_keys, stab_world.reg_loc, d, r), s16_keys, stab_world.reg_loc, cell_ref="cell:cell-01", run_loc=stab_world.run_loc, comp_loc=stab_world.comp_loc, issued_at_utc=_iso_us(end_us + 7_200_000_000), tag="r31-low")
    clk_b = ClockAttestation.from_dict(s_lfork.get_json_artifact(_make_clk(s_lfork, s16_keys, stab_world.reg_loc, "r32-bnd", end_us, unc_ms=0)), require_signed=True)
    _raises("stale or forked", lambda: verify_stabilization_period_completion(store=s_lfork, completion_locator=stab_world.comp_loc, observed_incident_rollback_locators=(), clock=clk_b, signature_verifier=stab_world.verifier, **{**stab_world.comp_pins, "retention_root_set_head_locator": rh2}))
