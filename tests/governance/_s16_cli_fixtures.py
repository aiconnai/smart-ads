"""Signed Subprojeto 16 stabilization & incident-rollback worlds stored in `FilesystemCellObjectStore`."""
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
from smart_ads.contracts import (CUTOVER_EXECUTION_RESULT_SCHEMA, CUTOVER_ROUTING_TARGET, ArtifactLocator, ConsumerDeploymentReadback, CutoverTarget, Gate4FreshnessProfile, Gate4VerificationRecord, IncidentRollbackReceipt, IncidentRollbackResult, IncidentRollbackTarget, P1Integrity, RollbackQueryLog, StabilizationHourBucket, StabilizationPeriodCompletionRecord, canonicalize_jcs, compute_gate4_valid_until_utc, compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc)
from smart_ads.contracts.gate4_cutover import (GATE4_MAXIMUM_AGE_SECONDS, GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS, GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS, GATE4_VALID_UNTIL_DERIVATION_RULE)
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.consumer import (ConsumerFeatureFlagContract, ReadEntrypointSelector, TripartiteCanonicalSide, TripartiteConsumerSide, TripartiteGitArtifactRef, TripartiteLegacySide, TripartiteTarget)
from smart_ads.contracts.effects import (AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, sort_artifact_locators)
from smart_ads.contracts.jcs import p1_content_digest
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.contracts.readiness_manifest import MANIFEST_PREREQUISITE_SLOTS, ManifestPrerequisiteSlot, MigrationManifest
from smart_ads.contracts.rollback_events import (FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent)
from smart_ads.contracts.rollback_protocol import RollbackPrestateRecord, jcs_id_set_digest
from smart_ads.contracts.seam import SeamGitArtifactRef, WheelObjectLocator
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.governance import _s14_cli_fixtures as s14
from tests.governance._pr45_fixtures import build_key_registry_entry, make_ed25519_keypair, sign_and_store_envelope
from tests.unit._s16_readiness_fixtures import put_deployment_config_slot, put_readiness_chain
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
SIGNER_NAMES = tuple(dict.fromkeys((*S16_STABILIZATION_ROLE_KEYS, *S16_INCIDENT_ROLLBACK_ROLE_KEYS, "clock", "capability_registry_authority", "consumer_routing_verifier")))
_E_AUTH, _E_RESV, _E_EXE, _E_CONS, _E_PRF = ("smart_ads/authorization_receipt/v1", "smart_ads/authorization_reservation_record/v1", "smart_ads/execution_receipt/v1", "smart_ads/authorization_consumption_record/v1", "smart_ads/effect_proof/v1")
_EF = "smart_ads/"
_ROLE_ACTIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "cutover_authorizer": ((_E_AUTH, "cutover_execution"),), "incident_rollback_authorizer": ((_E_AUTH, "incident_rollback"),),
    "reservation_service": ((_E_RESV, "cutover_execution"), (_E_RESV, "incident_rollback"), (_E_RESV, "readiness_attestation_sign"), (_E_RESV, "deployment_config_apply")),
    "cutover_executor": ((_E_EXE, "cutover_execution"), (_EF + "cutover_execution_result/v1", "sign")),
    "rollback_executor": ((_E_EXE, "incident_rollback"), (_EF + "incident_rollback_result/v1", "sign")),
    "consumption_ledger": ((_E_CONS, "cutover_execution"), (_E_CONS, "incident_rollback"), (_E_CONS, "readiness_attestation_sign"), (_E_CONS, "deployment_config_apply")),
    "readiness_builder": ((_E_PRF, "cutover_execution"), (_E_PRF, "incident_rollback"), (_E_PRF, "readiness_attestation_sign"), (_E_PRF, "deployment_config_apply"), (_EF + "migration_manifest/v1", "sign")),
    "readiness_validator": ((_EF + "manifest_validation_record/v1", "sign"), (_EF + "readiness_attestation_payload/v1", "sign")),
    "readiness_authorizer": ((_E_AUTH, "readiness_attestation_sign"), (_E_AUTH, "deployment_config_apply")),
    "readiness_attestation_executor": ((_E_EXE, "readiness_attestation_sign"),), "readiness_attestor": ((_EF + "readiness_attestation/v1", "sign"),),
    "deployment_verifier": ((_E_EXE, "deployment_config_apply"), (_EF + "deployment_config_execution_result/v1", "sign")),
    "gate4_policy_owner": ((_EF + "gate4_freshness_profile/v1", "sign"),), "gate4_verifier": ((_EF + "gate4_verification_record/v1", "sign"),),
    "certification_head_service": ((_EF + "live_certification_head/v1", "sign"),),
    "certification_transition_authority": ((_EF + "live_certification_certificate/v1", "sign"), (_EF + "live_certification_transition/v1", "sign")),
    "monitoring_verifier": ((_EF + "stabilization_hour_bucket/v1", "sign"),), "stabilization_verifier": ((_EF + "stabilization_period_completion_record/v1", "sign"),),
    "toggle_executor": ((_EF + "rollback_toggle_event/v1", "incident_rollback"),),
    "hermes_runtime": ((_EF + "feature_flag_ack_record/v1", "incident_rollback"), (_EF + "feature_flag_readback_record/v1", "incident_rollback")),
    "routing_runtime": ((_EF + "rollback_drain_record/v1", "incident_rollback"),),
    "rollback_verifier": ((_EF + "rollback_prestate_record/v1", "incident_rollback"), (_EF + "rollback_query_log/v1", "incident_rollback"), (_EF + "incident_rollback_receipt/v1", "sign")),
    "hermes_deployment_surface_verifier": ((_EF + "consumer_deployment_readback/v1", "sign"),), "clock": ((_EF + "clock_attestation/v1", "sign"),),
    "capability_registry_authority": ((_EF + "capability_invalidation_transition/v1", "sign"),), "consumer_routing_verifier": ((_EF + "consumer_feature_flag_contract/v1", "sign"),),
}
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
T_CUT_US = int((datetime.datetime(2026, 12, 1, 10, 15, 30, 123456, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1_000_000)
T_TOG_MS = int((datetime.datetime(2026, 12, 1, 15, 0, 0, tzinfo=datetime.timezone.utc) - _EPOCH).total_seconds() * 1000)
CUTOVER_TS, HEX40 = "2026-12-01T10:15:30.123456Z", "a" * 40
SHA_A, SHA_B, SHA_C = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "c" * 64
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
    if dst_root.exists(): shutil.rmtree(dst_root)
    shutil.copytree(src_root, dst_root)
    return dst_root
def make_keys(tmp: Path) -> dict[str, Key]:
    return {name: Key(*make_ed25519_keypair(tmp, name)) for name in SIGNER_NAMES}


def _put_registry(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], tmp: Path, *, key_until: Mapping[str, str] | None = None,
    key_from: Mapping[str, str] | None = None, role_overrides: Mapping[str, str] | None = None,
    action_overrides: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
) -> ArtifactLocator:
    anchor_pem, _, anchor_id = make_ed25519_keypair(tmp, "s16_anchor")
    until, v_from, roles, acts = key_until or {}, key_from or {}, role_overrides or {}, action_overrides or {}
    entries = [build_key_registry_entry(key_id=k.key_id, raw32=k.raw32, actions=acts.get(name, _ROLE_ACTIONS[name]),
                                        role=roles.get(name, name), valid_from_utc=v_from.get(name, "2025-01-01T00:00:00Z"),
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


def _put_ff_contract(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator]) -> ArtifactLocator:
    adp_sha = store.put_bytes(b"# smart_ads adapter\n").split(":", 1)[1]
    flg_sha = store.put_bytes(b"# smart_ads flag\n").split(":", 1)[1]
    adp = TripartiteGitArtifactRef("adapters/smart_ads.py", "a" * 40, adp_sha, refs["ga"])
    flg = TripartiteGitArtifactRef("flags/smart_ads.py", "b" * 40, flg_sha, refs["gf"])
    alg = AlgorithmProvenanceIdentity("algorithm:consumer-routing-verifier", "1.0.0", refs["gc"], CONSUMER_REPOSITORY, HEX40, "tools/routing.py", "d" * 40, "sha256:" + "9" * 64, "cpython-3.12", ConsumerFeatureFlagContract.SCHEMA)
    ff = ConsumerFeatureFlagContract(refs["run"], CONSUMER_REPOSITORY, HEX40, adp, flg, "smart_ads_live_read_enabled", False, "/legacy", CUTOVER_ROUTING_TARGET, (ReadEntrypointSelector("get_ads", "smart_ads.queries.get_ad_performance_v1"),), alg, refs["dg"])
    return _sign_put(store, keys, reg, ff.to_dict(), "consumer_routing_verifier")


def _put_readback(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
                  refs: Mapping[str, ArtifactLocator], tag: str, ts_ms: int) -> ArtifactLocator:
    clk = _make_clk(store, keys, reg, f"rb-{tag}", ts_ms * 1000)
    adp = TripartiteGitArtifactRef("adapters/smart_ads.py", "a" * 40, store.put_bytes(b"# smart_ads adapter\n").split(":", 1)[1], refs["ga"])
    flg = TripartiteGitArtifactRef("flags/smart_ads.py", "b" * 40, store.put_bytes(b"# smart_ads flag\n").split(":", 1)[1], refs["gf"])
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


def _put_manifest(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    slot_map: Mapping[str, ArtifactLocator],
) -> tuple[ArtifactLocator, str, str]:
    gap, sc = loc("smart_ads/git_artifact_provenance/v1", "gap"), loc("smart_ads/legacy_seam_contract/v1", "sc")
    leg = TripartiteLegacySide("mbras-tech/mbras-campaigns", HEX40, refs["seam"], SeamGitArtifactRef("seam/s.py", "a" * 40, SHA_B, gap), sc, sc.content_digest)
    can = TripartiteCanonicalSide("aiconnai/smart-ads", HEX40, WheelObjectLocator(SHA_C, 128), SHA_C, loc("smart_ads/wheel_build_provenance/v1", "wb"))
    adp = TripartiteGitArtifactRef("adapters/smart_ads.py", "a" * 40, store.put_bytes(b"# smart_ads adapter\n").split(":", 1)[1], refs["ga"])
    flg = TripartiteGitArtifactRef("flags/smart_ads.py", "b" * 40, store.put_bytes(b"# smart_ads flag\n").split(":", 1)[1], refs["gf"])
    con = TripartiteConsumerSide(CONSUMER_REPOSITORY, HEX40, adp, flg, refs["ff"], refs["dg"], SHA_C)
    tri = TripartiteTarget(leg, can, con)
    slots = tuple(ManifestPrerequisiteSlot(n, slot_map.get(n, loc(s, n))) for n, s in MANIFEST_PREREQUISITE_SLOTS)
    man = MigrationManifest(refs["run"], iso_us(T_CUT_US - 60_000_000, secs=True), refs["head"], tri, slots)
    man_loc = _sign_put(store, keys, reg, man.to_dict(), "readiness_builder")
    return man_loc, p1_content_digest(store.get_json_artifact(man_loc)), tri.tripartite_digest


def _put_g4_record(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
                   refs: dict[str, ArtifactLocator], cert_until: str) -> tuple[ArtifactLocator, str, str, str]:
    g4_ts, prev_head = T_CUT_US - 30_000_000, loc("smart_ads/live_certification_head/v1", "prev")
    g4_clk, g4_until = _make_clk(store, keys, reg, "g4-clk", g4_ts), compute_gate4_valid_until_utc(iso_us(g4_ts), cert_until)
    c7b, g3, ce, re_ = loc("smart_ads/certification_7b_record/v1", "c7b"), loc("smart_ads/gate3_selection_receipt/v1", "g3"), loc("smart_ads/effect_proof/v1", "ce"), loc("smart_ads/effect_proof/v1", "re")
    trn_loc = _sign_put(store, keys, reg, {
        "$schema": "smart_ads/live_certification_transition/v1", "migration_run_context_locator": refs["run"].to_dict(), "transition_kind": "recertification",
        "certification_7b_locator": c7b.to_dict(), "gate3_selection_locator": g3.to_dict(), "candidate_effect_proof_locator": ce.to_dict(),
        "reference_effect_proof_locator": re_.to_dict(), "certified_fingerprint_digest": SHA_C, "previous_head_locator": prev_head.to_dict(),
        "finalized_at_utc": iso_us(T_CUT_US - 130_000_000, secs=True)}, "certification_transition_authority")
    refs["prof"] = _sign_put(store, keys, reg, {
        "$schema": Gate4FreshnessProfile.SCHEMA, "profile_id": "g4-prof-s16", "policy_owner": "principal:g4-policy", "maximum_age_seconds": GATE4_MAXIMUM_AGE_SECONDS,
        "maximum_clock_uncertainty_ms": GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS, "maximum_cutover_dispatch_deadline_seconds": GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS,
        "valid_until_derivation_rule": GATE4_VALID_UNTIL_DERIVATION_RULE, "issued_at_utc": iso_us(T_CUT_US - 60_000_000, secs=True),
        "valid_until_utc": iso_us(T_CUT_US + 300_000_000, secs=True)}, "gate4_policy_owner")
    refs["cert"] = _sign_put(store, keys, reg, {
        "$schema": "smart_ads/live_certification_certificate/v1", "migration_run_context_locator": refs["run"].to_dict(), "certified_fingerprint_digest": SHA_C,
        "transition_locator": trn_loc.to_dict(), "issued_at_utc": iso_us(T_CUT_US - 120_000_000, secs=True), "valid_until_utc": cert_until}, "certification_transition_authority")
    refs["head"] = _sign_put(store, keys, reg, {
        "$schema": "smart_ads/live_certification_head/v1", "migration_run_context_locator": refs["run"].to_dict(), "head_epoch": 3, "transition_locator": trn_loc.to_dict(),
        "certificate_locator": refs["cert"].to_dict(), "certified_fingerprint_digest": SHA_C, "previous_head_locator": prev_head.to_dict(),
        "published_at_utc": iso_us(T_CUT_US - 110_000_000, secs=True)}, "certification_head_service")
    slot_map = {"certification_7b": c7b, "gate3_selection": g3, "candidate_live_call_7b_effect_proof": ce, "reference_live_call_7b_effect_proof": re_,
                "live_certification_transition": trn_loc, "live_certification_certificate": refs["cert"], "deployment_config_effect_proof": refs["dep_proof"]}
    refs["man"], man_digest, tri_digest = _put_manifest(store, keys, reg, refs, slot_map)
    graph_digest = put_readiness_chain(lambda d, r: _sign_put(store, keys, reg, d, r), lambda t, u: _make_clk(store, keys, reg, t, u), refs, man_digest, tri_digest, T_CUT_US)
    inputs = sort_artifact_locators(tuple(refs[k] for k in ("run", "man", "mvr", "pay", "att", "rep", "head", "cert", "seam", "prof")), field_name="resolved_inputs")
    doc = {
        "$schema": Gate4VerificationRecord.SCHEMA, "verification_id": "g4-s16-01", "migration_run_context_locator": refs["run"].to_dict(),
        "manifest_locator": refs["man"].to_dict(), "manifest_digest": man_digest, "manifest_validation_record_locator": refs["mvr"].to_dict(),
        "manifest_validation_record_digest": refs["mvr"].content_digest, "readiness_attestation_payload_locator": refs["pay"].to_dict(),
        "readiness_attestation_locator": refs["att"].to_dict(), "readiness_attestation_effect_proof_locator": refs["rep"].to_dict(),
        "live_certification_head_locator": refs["head"].to_dict(), "live_certification_head_epoch": 3, "live_certification_head_digest": refs["head"].content_digest,
        "live_certification_certificate_locator": refs["cert"].to_dict(), "certified_fingerprint_digest": SHA_C, "legacy_seam_release_locator": refs["seam"].to_dict(),
        "resolved_input_locator_set": [i.to_dict() for i in inputs], "resolved_graph_digest": graph_digest, "tripartite_equality_digest": tri_digest,
        "effect_proof_set_digest": SHA_C, "verifier_build_digest": SHA_C, "verifier_profile_digest": SHA_C, "gate4_freshness_profile_locator": refs["prof"].to_dict(),
        "gate4_freshness_profile_digest": refs["prof"].content_digest, "clock_attestation_locator": g4_clk.to_dict(), "verified_at_utc": iso_us(g4_ts),
        "valid_until_utc": g4_until, "verification_status": "PASS"}
    return _sign_put(store, keys, reg, doc, "gate4_verifier"), g4_until, man_digest, tri_digest


def _put_cutover_chain(store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator,
                       refs: dict[str, ArtifactLocator]) -> tuple[dict[str, Any], ArtifactLocator, ArtifactLocator, str]:
    cert_until = iso_us(T_CUT_US + 600_000_000, secs=True)
    refs["g4"], g4_until, man_digest, tri_digest = _put_g4_record(store, keys, reg, refs, cert_until)
    cut_res_clk, cut_pre_clk = _make_clk(store, keys, reg, "cut-res", T_CUT_US - 10_000_000), _make_clk(store, keys, reg, "cut-pre", T_CUT_US)
    cut_core = {
        "$schema": CUTOVER_EXECUTION_RESULT_SCHEMA, "cutover_result_id": "cut-res-s16", "migration_run_context_locator": refs["run"].to_dict(),
        "gate4_verification_record_locator": refs["g4"].to_dict(), "gate4_verification_record_digest": refs["g4"].content_digest,
        "tripartite_cutover_digest": tri_digest, "tenant_ref": "tenant:ibvi", "binding_ref": "binding:main",
        "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": HEX40, "consumer_feature_flag_contract_locator": refs["ff"].to_dict(),
        "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(), "consumer_deployment_readback_locator": refs["rb"].to_dict(),
        "consumer_deployment_readback_digest": refs["rb"].content_digest, "flag_key": "smart_ads_live_read_enabled", "routing_target": CUTOVER_ROUTING_TARGET,
        "live_certification_head_locator": refs["head"].to_dict(), "live_certification_head_epoch": 3, "live_certification_head_digest": refs["head"].content_digest,
        "certified_fingerprint_digest": SHA_C, "reservation_clock_attestation_locator": cut_res_clk.to_dict(),
        "reservation_observed_head_locator": refs["head"].to_dict(), "reservation_observed_certificate_locator": refs["cert"].to_dict(),
        "pre_io_clock_attestation_locator": cut_pre_clk.to_dict(), "pre_io_observed_head_locator": refs["head"].to_dict(),
        "pre_io_observed_certificate_locator": refs["cert"].to_dict(), "effective_cutover_at_utc": CUTOVER_TS, "cutover_status": "cutover_completed",
    }
    cut_loc = _sign_put(store, keys, reg, cut_core, "cutover_executor")
    subj = CutoverTarget(
        "cutover_target", refs["run"], refs["man"], man_digest, refs["mvr"], refs["mvr"].content_digest, refs["att"], refs["att"].content_digest,
        refs["rep"], refs["rep"].content_digest, refs["g4"], refs["g4"].content_digest, g4_until, refs["seam"], refs["seam"].content_digest,
        tri_digest, "tenant:ibvi", "binding:main", CONSUMER_REPOSITORY, HEX40, refs["ff"], refs["dg"], refs["rb"], refs["rb"].content_digest,
        "smart_ads_live_read_enabled", CUTOVER_ROUTING_TARGET, refs["head"], 3, refs["head"].content_digest, SHA_C, refs["cert"], cert_until,
    ).to_dict()
    preds = sort_artifact_locators(tuple(refs[k] for k in ("man", "mvr", "att", "rep", "g4", "seam")), field_name="preds")
    base = {"migration_run_context_locator": refs["run"].to_dict(), "action": "cutover_execution", "dag_slot": "cutover_effect_proof"}
    auth = _sign_put(store, keys, reg, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:cut-s16", "subject": subj, "parameters_digest": SHA_C,
        "predecessor_locators": [p.to_dict() for p in preds], "approving_principal_ref": "principal:cut-01",
        "single_use_nonce": "nonce-cut-s16", "issued_at_utc": iso_us(T_CUT_US - 20_000_000), "valid_until_utc": iso_us(T_CUT_US + 270_000_000),
    }, "cutover_authorizer")
    proof = _put_effect_tail(store, keys, reg, base, subj, ("nonce-cut-s16", auth, cut_loc),
                             ("reservation_service", "cutover_executor", "consumption_ledger", "readiness_builder"),
                             tuple(iso_us(T_CUT_US - d) for d in (10_000_000, 0, -1_000_000, -2_000_000)))
    return cut_core, cut_loc, proof, tri_digest


def _put_bucket(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, bclks: tuple[ArtifactLocator, ArtifactLocator], idx: int, tri_digest: str, *,
    err: int = 0, gw: int = 100_001, signer: str = "monitoring_verifier", suffix: str = "ok",
) -> ArtifactLocator:
    start, end = compute_stabilization_bucket_window(CUTOVER_TS, idx)
    mid = iso_us(T_CUT_US + idx * 3_600_000_000 + 1_000)
    clk_start, clk_end = bclks
    slo = bool(gw > 0 and err * 100_000 < gw)
    core = {
        "$schema": StabilizationHourBucket.SCHEMA, "bucket_id": f"stab-{idx:03d}-{suffix}", "migration_run_context_locator": refs["run"].to_dict(),
        "cutover_execution_result_locator": cut_loc.to_dict(), "cutover_execution_result_digest": cut_loc.content_digest, "tripartite_cutover_digest": tri_digest,
        "consumer_feature_flag_contract_locator": refs["ff"].to_dict(), "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "routing_target": CUTOVER_ROUTING_TARGET, "effective_cutover_at_utc": CUTOVER_TS,
        "bucket_index": idx, "bucket_start_at_utc": start, "bucket_end_at_utc": end, "gateway_query_count": gw, "error_count": err,
        "slo_max_error_rate_ppm": 10, "expected_baseline_query_count": 90_000, "baseline_source_ref": "baseline:hourly", "telemetry_source_ref": "telemetry:prom",
        "flag_routing_evidence": [
            {"source_ref": "src:conductor", "observed_flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": True,
             "observed_routing_target": CUTOVER_ROUTING_TARGET, "observed_at_utc": start, "clock_attestation_locator": clk_start.to_dict()},
            {"source_ref": "src:hermes", "observed_flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": True,
             "observed_routing_target": CUTOVER_ROUTING_TARGET, "observed_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        ],
        "monitor_heartbeat": {"monitor_ref": "mon:health", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": mid, "clock_attestation_locator": clk_start.to_dict()},
        "slo_met": slo, "evaluated_at_utc": end, "clock_attestation_locator": clk_end.to_dict(),
    }
    return _sign_put(store, keys, reg, core, signer)


def _put_incident_branch(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, cut_proof: ArtifactLocator, bad_bucket: ArtifactLocator, tri_digest: str, swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    pre_clk, prb_clk = _make_clk(store, keys, reg, "inc-pre", (T_TOG_MS - 30_000) * 1000), _make_clk(store, keys, reg, "inc-prb", (T_TOG_MS - 31_000) * 1000)
    pre_loc = _sign_put(store, keys, reg, {
        "$schema": RollbackPrestateRecord.SCHEMA, "migration_run_context_locator": refs["run"].to_dict(), "rollback_mode": "incident_rollback",
        "consumer_repository": CONSUMER_REPOSITORY, "consumer_commit_sha": HEX40, "consumer_deployment_readback_locator": refs["rb"].to_dict(),
        "consumer_deployment_readback_digest": refs["rb"].content_digest, "consumer_feature_flag_contract_locator": refs["ff"].to_dict(),
        "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(), "routing_target": CUTOVER_ROUTING_TARGET,
        "flag_readback_probe": {"flag_key": "smart_ads_live_read_enabled", "observed_enabled": True, "routing_target": CUTOVER_ROUTING_TARGET,
                                "probed_at_utc": iso_ms(T_TOG_MS - 31_000), "probe_clock_attestation_locator": prb_clk.to_dict()},
        "fallback_health_probe": {"probe_target": "legacy_fallback", "healthy": True, "http_status": 200, "probe_latency_ms": 5,
                                  "probed_at_utc": iso_ms(T_TOG_MS - 31_000), "probe_clock_attestation_locator": prb_clk.to_dict()},
        "recorded_at_utc": iso_ms(T_TOG_MS - 30_000), "clock_attestation_locator": pre_clk.to_dict(),
    }, "rollback_verifier")
    disqs = sort_artifact_locators((bad_bucket,), field_name="disq")
    subj = IncidentRollbackTarget("incident_rollback_target", refs["run"], cut_proof, cut_loc, cut_loc.content_digest, tri_digest, CUTOVER_TS, disqs, pre_loc,
                                  CONSUMER_REPOSITORY, HEX40, refs["rb"], refs["rb"].content_digest, refs["ff"], refs["dg"], "smart_ads_live_read_enabled", CUTOVER_ROUTING_TARGET, True).to_dict()
    base = {"migration_run_context_locator": refs["run"].to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}
    preds = sort_artifact_locators([cut_proof, cut_loc, pre_loc, *disqs], field_name="preds")
    auth = _sign_put(store, keys, reg, {
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": "auth:inc-01", "subject": subj, "parameters_digest": SHA_C,
        "predecessor_locators": [p.to_dict() for p in preds], "approving_principal_ref": "principal:inc-01", "single_use_nonce": "nonce-inc-01",
        "issued_at_utc": iso_ms(T_TOG_MS - 20_000), "valid_until_utc": iso_ms(T_TOG_MS + 600_000),
    }, "incident_rollback_authorizer")
    return _finish_incident_artifacts(store, keys, reg, refs, cut_loc, cut_proof, pre_loc, auth, subj, disqs, base, tri_digest, swaps)


def _finish_incident_artifacts(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, cut_proof: ArtifactLocator, pre_loc: ArtifactLocator, auth: ArtifactLocator,
    subj: dict[str, Any], disqs: tuple[ArtifactLocator, ...], base: Mapping[str, Any], tri_digest: str, swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    c = {k: _make_clk(store, keys, reg, f"ev-{k}", ms * 1000)
         for k, ms in (("tog", T_TOG_MS), ("ack", T_TOG_MS + 100), ("drn", T_TOG_MS + 200),
                       ("rbk", T_TOG_MS + 300), ("res", T_TOG_MS + 350), ("qlog", T_TOG_MS + 600), ("rcpt", T_TOG_MS + 900))}
    ev_c = {"migration_run_context_locator": refs["run"].to_dict(), "rollback_mode": "incident_rollback"}
    tog = _sign_put(store, keys, reg, {
        "$schema": RollbackToggleEvent.SCHEMA, **ev_c, "authorization_locator": auth.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "target_flag_enabled": False, "routing_target": CUTOVER_ROUTING_TARGET,
        "boundary_query_ids": ["b-000"], "toggled_at_utc": iso_ms(T_TOG_MS), "toggle_epoch_ms": T_TOG_MS, "clock_attestation_locator": c["tog"].to_dict(),
    }, "toggle_executor")
    ack = _sign_put(store, keys, reg, {
        "$schema": FeatureFlagAckRecord.SCHEMA, **ev_c, "toggle_event_locator": tog.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": False, "routing_target": CUTOVER_ROUTING_TARGET,
        "observed_boundary_query_ids": ["b-000"], "acked_at_utc": iso_ms(T_TOG_MS + 100), "ack_epoch_ms": T_TOG_MS + 100, "clock_attestation_locator": c["ack"].to_dict(),
    }, "hermes_runtime")
    drn = _sign_put(store, keys, reg, {
        "$schema": RollbackDrainRecord.SCHEMA, **ev_c, "toggle_event_locator": tog.to_dict(), "drained_query_ids": ["b-000", "g-001"],
        "all_inflight_drained": True, "drained_at_utc": iso_ms(T_TOG_MS + 200), "drain_epoch_ms": T_TOG_MS + 200, "clock_attestation_locator": c["drn"].to_dict(),
    }, "routing_runtime")
    rbk = _sign_put(store, keys, reg, {
        "$schema": FeatureFlagReadbackRecord.SCHEMA, **ev_c, "drain_record_locator": drn.to_dict(),
        "flag_key": "smart_ads_live_read_enabled", "observed_flag_enabled": False, "routing_target": CUTOVER_ROUTING_TARGET,
        "post_drain_confirmed": True, "readback_at_utc": iso_ms(T_TOG_MS + 300), "readback_epoch_ms": T_TOG_MS + 300, "clock_attestation_locator": c["rbk"].to_dict(),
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
    return _put_receipt_and_qlog(store, keys, reg, refs, cut_loc, cut_proof, pre_loc, (tog, ack, drn, rbk, res_loc, proof, disqs, c["qlog"], c["rcpt"]), tri_digest, swaps)


def _put_receipt_and_qlog(
    store: FilesystemCellObjectStore, keys: Mapping[str, Key], reg: ArtifactLocator, refs: Mapping[str, ArtifactLocator],
    cut_loc: ArtifactLocator, cut_proof: ArtifactLocator, pre_loc: ArtifactLocator, bundle: tuple[Any, ...], tri_digest: str, swaps: Mapping[str, str],
) -> dict[str, ArtifactLocator]:
    tog, ack, drn, rbk, res_loc, proof, disqs, q_clk, r_clk = bundle
    entries = sorted([
        {"query_id": "g-000", "dispatch_epoch_ms": T_TOG_MS - 5000, "completion_epoch_ms": T_TOG_MS - 4990, "route": "gateway", "latency_ms": 10, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "g-001", "dispatch_epoch_ms": T_TOG_MS - 200, "completion_epoch_ms": T_TOG_MS + 50, "route": "gateway", "latency_ms": 250, "status": "ok", "observed_flag_enabled": True, "boundary_member": False},
        {"query_id": "b-000", "dispatch_epoch_ms": T_TOG_MS + 50, "completion_epoch_ms": T_TOG_MS + 150, "route": "legacy", "latency_ms": 100, "status": "ok", "observed_flag_enabled": False, "boundary_member": True},
        {"query_id": "l-000", "dispatch_epoch_ms": T_TOG_MS + 500, "completion_epoch_ms": T_TOG_MS + 510, "route": "legacy", "latency_ms": 10, "status": "ok", "observed_flag_enabled": False, "boundary_member": False},
    ], key=lambda e: (e["query_id"].encode("utf-8"), e["dispatch_epoch_ms"]))
    qlog = _sign_put(store, keys, reg, {
        "$schema": RollbackQueryLog.SCHEMA, "migration_run_context_locator": refs["run"].to_dict(), "rollback_mode": "incident_rollback",
        "toggle_event_locator": tog.to_dict(), "entries": entries, "log_captured_at_utc": iso_ms(T_TOG_MS + 600),
        "clock_attestation_locator": q_clk.to_dict(), "log_entries_digest": s14.jcs_sha256(entries),
    }, "rollback_verifier")
    final_rb = _put_readback(store, keys, reg, refs, "final", T_TOG_MS + 700)
    all_ids = jcs_id_set_digest(("b-000", "g-000", "g-001", "l-000"))
    rcpt = _sign_put(store, keys, reg, {
        "$schema": IncidentRollbackReceipt.SCHEMA, "incident_rollback_receipt_id": "inc-rcpt-01", "migration_run_context_locator": refs["run"].to_dict(),
        "cutover_effect_proof_locator": cut_proof.to_dict(), "cutover_execution_result_locator": cut_loc.to_dict(), "cutover_execution_result_digest": cut_loc.content_digest,
        "tripartite_cutover_digest": tri_digest, "effective_cutover_at_utc": CUTOVER_TS, "disqualifying_evidence_locators": [d.to_dict() for d in disqs],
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
    signer: Mapping[str, str] | None = None, key_until: Mapping[str, str] | None = None, key_from: Mapping[str, str] | None = None,
    role_overrides: Mapping[str, str] | None = None, action_overrides: Mapping[str, tuple[tuple[str, str], ...]] | None = None,
) -> S16World:
    """Seed a signed S16 store (`include_completion` / `include_incident` select clean stabilization or incident branch)."""
    root = tmp / "store"
    store = FilesystemCellObjectStore(root)
    reg = _put_registry(store, keys, tmp / "anchor_keys", key_until=key_until, key_from=key_from, role_overrides=role_overrides, action_overrides=action_overrides)
    swaps = dict(signer or {})
    ref_schemas = (
        ("run", "migration_run_context"), ("ff", "consumer_feature_flag_contract"), ("dg", "ibvi_ads_delegation_contract"),
        ("seam", "legacy_seam_release"), ("ga", "git_artifact_provenance"), ("gf", "git_artifact_provenance"), ("gc", "git_artifact_provenance"))
    refs: dict[str, ArtifactLocator] = {k: loc(f"smart_ads/{s}/v1", k) for k, s in ref_schemas}
    refs["ff"] = _put_ff_contract(store, keys, reg, refs)
    put_deployment_config_slot(lambda d, r: _sign_put(store, keys, reg, d, r), refs, T_CUT_US, commit_sha=HEX40)
    refs["rb"] = _put_readback(store, keys, reg, refs, "cut", T_CUT_US // 1000 - 20_000)
    _, cut_loc, cut_proof, tri_digest = _put_cutover_chain(store, keys, reg, refs)
    bclks = [_make_clk(store, keys, reg, f"bclk-{i}", T_CUT_US + i * 3_600_000_000) for i in range(337 if include_completion else 2)]
    b_role = swaps.get("verify-stabilization-hour-bucket", "monitoring_verifier")
    buckets = [_put_bucket(store, keys, reg, refs, cut_loc, (bclks[i], bclks[i + 1]), i, tri_digest,
                           signer=b_role if i == 0 else "monitoring_verifier") for i in range(336 if include_completion else 1)]
    locs: dict[str, ArtifactLocator] = {"bucket_0": buckets[0], "cut_loc": cut_loc, "cut_proof": cut_proof}
    if include_completion:
        end = compute_stabilization_coverage_end_utc(CUTOVER_TS)
        locs["comp"] = _sign_put(store, keys, reg, {
            "$schema": StabilizationPeriodCompletionRecord.SCHEMA, "completion_id": "comp-s16-01",
            "migration_run_context_locator": refs["run"].to_dict(), "cutover_effect_proof_locator": cut_proof.to_dict(),
            "cutover_execution_result_locator": cut_loc.to_dict(), "cutover_execution_result_digest": cut_loc.content_digest,
            "tripartite_cutover_digest": tri_digest, "consumer_feature_flag_contract_locator": refs["ff"].to_dict(),
            "ibvi_ads_delegation_contract_locator": refs["dg"].to_dict(), "flag_key": "smart_ads_live_read_enabled",
            "routing_target": CUTOVER_ROUTING_TARGET, "effective_cutover_at_utc": CUTOVER_TS,
            "coverage_start_at_utc": CUTOVER_TS, "coverage_end_at_utc": end,
            "bucket_locators": [b.to_dict() for b in buckets], "bucket_count": 336, "gap_count": 0,
            "completed_at_utc": end, "clock_attestation_locator": bclks[336].to_dict(),
        }, swaps.get("verify-stabilization-period-completion", "stabilization_verifier"))
    if include_incident:
        bad_bucket = _put_bucket(store, keys, reg, refs, cut_loc, (bclks[0], bclks[1]), 0, tri_digest, err=1, gw=100_000, suffix="disq")
        locs.update(_put_incident_branch(store, keys, reg, refs, cut_loc, cut_proof, bad_bucket, tri_digest, swaps))
    return S16World(root, keys, reg, locs)


def signed_envelope(w: S16World, body: Mapping[str, Any], signer: str) -> dict[str, Any]:
    key = w.keys[signer]
    unsigned = {**body, "integrity": P1Integrity(key.key_id, w.registry_loc).to_dict()}
    return p1.sign_envelope(unsigned, PR45_CLI_P1_DOMAIN_PREFIXES[str(body["$schema"])], key.pem)


_PROBE_TAIL = '''def _op_probe_registry_pinned(ctx):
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
        ("bucket.monitor_heartbeat.heartbeat_at_utc late", env("stabilization_hour_bucket", m, evaluated_at_utc=TS_EARLY, monitor_heartbeat={"heartbeat_at_utc": TS_LATE}), OUTSIDE),
        ("bucket.flag_routing_evidence[*].observed_at_utc late", env("stabilization_hour_bucket", m, evaluated_at_utc=TS_EARLY, flag_routing_evidence=[{"observed_at_utc": TS_EARLY}, {"observed_at_utc": TS_LATE}]), OUTSIDE),
        ("prestate.flag_readback_probe.probed_at_utc late", env("rollback_prestate_record", "rollback_verifier", rollback_mode="incident_rollback", recorded_at_utc=TS_EARLY, flag_readback_probe={"probed_at_utc": TS_LATE}), OUTSIDE),
        ("prestate.fallback_health_probe.probed_at_utc late", env("rollback_prestate_record", "rollback_verifier", rollback_mode="incident_rollback", recorded_at_utc=TS_EARLY, fallback_health_probe={"probed_at_utc": TS_LATE}), OUTSIDE),
        ("bucket without timestamp fails closed", env("stabilization_hour_bucket", m, bucket_id="x"), TIMELESS),
        ("authorization future valid_until_utc ignored", env("authorization_receipt", "cutover_authorizer", action="cutover_execution", issued_at_utc=TS_EARLY, valid_until_utc=TS_LATE), "PASS"),
        ("timeless schema passes", env("consumer_feature_flag_contract", "consumer_routing_verifier", flag_key="f"), "PASS"),
    ]
