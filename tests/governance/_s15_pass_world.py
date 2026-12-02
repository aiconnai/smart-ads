"""Stub-free signed Subprojeto 14/15 `PASS` world for the wheel-backed Gate-4 CLI end-to-end tests.

On top of `_s15_pass_upstream` (S11–S13, 7B, live certification) it signs the real S14 rollback drill bound to the real S13
acceptance, the 19-slot `MigrationManifest` with its recomputed reachability closure, the validation record, the readiness
attestation chain, the Gate-4 record and the cutover chain with a fresh pre-I/O readback, all under the same registry.
"""
from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.application.gate4_cutover_verification import S15_ALL_ROLE_KEYS
from smart_ads.application.readiness_manifest_slots import S15_CERT_7B_ROLE_KEYS, S15_MANIFEST_ROLE_KEYS
from smart_ads.application.readiness_manifest_verification import compute_profile_inventory_digest
from smart_ads.application.retention_service import compute_retention_reachability_graph
from smart_ads.application.rollback_drill_checks import ROLLBACK_ROLE_KEYS
from smart_ads.contracts.effects import sort_artifact_locators
from smart_ads.contracts.gate4_cutover import compute_gate4_valid_until_utc
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.readiness_manifest import MANIFEST_PREREQUISITE_SLOTS, compute_effect_proof_set_digest, compute_resolved_graph_digest
from smart_ads.contracts.schemas import compute_schema_bundle_digest
from smart_ads.contracts.shadow_proof_set import OperationalReadProofSet
from tests.governance import _s14_cli_fixtures as s14
from tests.governance import _s15_pass_upstream as up

T0, IDENTITY = s14.T0, ("sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64)
G4_ID = {"verifier_build_digest": "sha256:" + "4" * 64, "verifier_profile_digest": "sha256:" + "5" * 64}
ATT_T, CUT_T = (72, 600, 73, 75, 76, 77), (90, 600, 91, 101, 102, 103)
_EFFECT_SLOTS = (
    "workload_identity_effect_proof", "deployment_config_effect_proof", "candidate_live_call_7b_effect_proof",
    "reference_live_call_7b_effect_proof", "shadow_mode_effect_proof", "rollback_test_effect_proof")
CLI_COMMANDS = ("verify-manifest-validation", "verify-readiness-attestation", "verify-gate4-verification", "verify-cutover-execution")
VERIFIED = dict(zip(CLI_COMMANDS, ("manifest_validation_record", "readiness_attestation", "gate4_verification_record", "cutover_execution_result")))


def _at(seconds: float) -> str:
    return s14.iso(T0 + round(seconds * 1000))


def _clock(env: up.Env, tag: str, seconds: float, unc: int = 10) -> ArtifactLocator:
    return env.sign(s14.make_clock(tag, T0 + round(seconds * 1000), unc), "clock")


def seed_s14(env: up.Env) -> None:
    """Real S14 rollback drill bound to the S13 acceptance, activation readback and the tripartite consumer contracts."""
    lc, cons = env.locs, env.locs["cons"]
    keys = {r: env.keys[r if r in up.SHARED_ROLLBACK else f"rb_{r}"] for r in ROLLBACK_ROLE_KEYS} | {"clock": env.keys["clock"]}
    cfg = SimpleNamespace(t=dict(s14.TIMES), over={}, signer={}, entries=(), unc={}, tag="proto-s15")
    ctx = s14._Ctx(env.store, keys, env.reg, cfg, {"readback": lc["s13_readback"], "flag": cons["ff_loc"], "delegation": cons["del_loc"],
                                                   "acceptance": lc["acceptance"]})
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(s14, "RUN", lc["run"])
        mp.setattr(s14, "SHA40", cons["c_sha"])
        for seed in (s14._seed_target, s14._seed_auth, s14._seed_events, s14._seed_result_and_proof, s14._seed_log_and_receipt):
            seed(ctx)
        lc["clock:outer"] = ctx.clock("outer", T0 + 70_000, 250)
    lc["rollback_proof"], lc["rollback_receipt"] = ctx.locs["proof"], ctx.locs["receipt"]


def _slots(env: up.Env) -> dict[str, ArtifactLocator]:
    lc, ps = env.locs, OperationalReadProofSet.from_dict(env.store.get_json_artifact(env.locs["proof_set"]), require_signed=True)
    env.locs["ops"] = ps.operational_read_effect_proof_locators
    return {"decomposition_manifest": lc["dm"], "delivery_mode_decision": lc["decision"], "legacy_live_read_activation": lc["act"],
            "gov1_convergence": lc["can"]["conv_loc"], "certification_7a": lc["can"]["cert7a_loc"], "gate3_selection": lc["gate3"],
            "workload_identity_effect_proof": lc["wi"], "deployment_config_effect_proof": lc["dep"], "candidate_live_call_7b_effect_proof": lc["7b_candidate"],
            "reference_live_call_7b_effect_proof": lc["7b_reference"], "certification_7b": lc["cert7b"], "live_certification_transition": lc["transition"],
            "live_certification_certificate": lc["certificate"], "seam_parity": lc["parity"], "shadow_mode_effect_proof": lc["shadow_proof"],
            "shadow_acceptance": lc["acceptance"], "operational_read_proof_set": lc["proof_set"],
            "rollback_test_effect_proof": lc["rollback_proof"], "rollback_test_receipt": lc["rollback_receipt"]}


def seed_manifest_and_validation(env: up.Env) -> None:
    """The 19-slot manifest and its validation record carrying the recomputed closure and M3 digests."""
    lc, slots = env.locs, _slots(env)
    lc["manifest"] = env.sign({"$schema": "smart_ads/migration_manifest/v1", "migration_run_context_locator": lc["run"].to_dict(),
                               "generated_at_utc": s14.iso(T0 + 65_000), "live_certification_head_locator": lc["head"].to_dict(),
                               "tripartite_target": lc["target"].to_dict(),
                               "prerequisite_locators": [{"slot": n, "locator": slots[n].to_dict()} for n, _ in MANIFEST_PREREQUISITE_SLOTS]},
                              "readiness_builder")
    closure = compute_retention_reachability_graph((lc["manifest"],), store=env.store, parquet_codec=StdlibParquetLandingCodec())
    resolved = tuple(closure.reachable_artifact_locators)
    lc["digests"] = {
        "migration_run_context_locator": lc["run"].to_dict(), "manifest_locator": lc["manifest"].to_dict(),
        "manifest_digest": env.store.get_json_artifact(lc["manifest"])["integrity"]["content_digest"],
        "resolved_graph_digest": compute_resolved_graph_digest(resolved), "tripartite_equality_digest": lc["target"].tripartite_digest,
        "effect_proof_set_digest": compute_effect_proof_set_digest([*(slots[n] for n in _EFFECT_SLOTS), *lc["ops"]])}
    head = lc["head"]
    lc["record"] = env.sign({
        "$schema": "smart_ads/manifest_validation_record/v1", **{k: v for k, v in lc["digests"].items() if k != "resolved_graph_digest"},
        "observed_live_certification_head_locator": head.to_dict(), "observed_live_certification_head_epoch": 1,
        "observed_live_certification_head_digest": head.content_digest, "validator_binary_digest": IDENTITY[0],
        "validator_build_digest": IDENTITY[1], "validator_source_digest": IDENTITY[2], "schema_bundle_digest": compute_schema_bundle_digest(),
        "profile_inventory_digest": compute_profile_inventory_digest(), "clock_attestation_locator": lc["clock:outer"].to_dict(),
        "validated_at_utc": s14.iso(T0 + 70_000), "resolved_locator_set": [loc.to_dict() for loc in resolved],
        "resolved_graph_digest": lc["digests"]["resolved_graph_digest"], "rollback_receipt_digest": lc["rollback_receipt"].content_digest,
        "validation_status": "PASS"}, "readiness_validator")
    lc["digests"].update(manifest_validation_record_locator=lc["record"].to_dict(), manifest_validation_record_digest=lc["record"].content_digest)


def seed_attestation(env: up.Env) -> None:
    lc, common = env.locs, env.locs["digests"]
    lc["payload"] = payload = env.sign({"$schema": "smart_ads/readiness_attestation_payload/v1", "payload_id": "payload-s15", **common,
                                        "finalized_at_utc": _at(71), "payload_status": "ready_for_attestation"}, "readiness_validator")
    subject = {"subject_kind": "readiness_attestation_target", **common, "readiness_attestation_payload_locator": payload.to_dict(),
               "readiness_attestation_payload_digest": payload.content_digest}

    def attestation(auth: ArtifactLocator, resv: ArtifactLocator) -> ArtifactLocator:
        return env.sign({"$schema": "smart_ads/readiness_attestation/v1", "payload_locator": payload.to_dict(), "payload_digest": payload.content_digest,
                         "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(), "attested_at_utc": _at(74),
                         "decision": "ready"}, "readiness_attestor")

    preds = [payload, lc["manifest"], lc["record"]]
    lc["att_proof"], lc["att"] = up.effect_chain(env, ("readiness_attestation_sign", "readiness_attestation_effect_proof", "att"), subject, preds,
                                                 attestation, tuple(_at(s) for s in ATT_T), up.s15_roles("readiness_attestation_executor"))


def seed_gate4(env: up.Env) -> None:
    lc = env.locs
    lc["g4_profile"] = profile = env.sign({
        "$schema": "smart_ads/gate4_freshness_profile/v1", "profile_id": "gate4-profile-1", "policy_owner": "principal:gate4-owner",
        "maximum_age_seconds": 300, "maximum_clock_uncertainty_ms": 1000, "maximum_cutover_dispatch_deadline_seconds": 60,
        "valid_until_derivation_rule": "min(verified_at_utc + 300s, certificate.valid_until_utc)", "issued_at_utc": "2026-12-01T00:00:00Z",
        "valid_until_utc": "2026-12-02T00:00:00Z"}, "gate4_policy_owner")
    inputs = (lc["run"], lc["manifest"], lc["record"], lc["payload"], lc["att"], lc["att_proof"], lc["head"], lc["certificate"], lc["release"], profile)
    lc["g4"] = env.sign({
        "$schema": "smart_ads/gate4_verification_record/v1", "verification_id": "verification-s15", **lc["digests"],
        "readiness_attestation_payload_locator": lc["payload"].to_dict(), "readiness_attestation_locator": lc["att"].to_dict(),
        "readiness_attestation_effect_proof_locator": lc["att_proof"].to_dict(), "live_certification_head_locator": lc["head"].to_dict(),
        "live_certification_head_epoch": 1, "live_certification_head_digest": lc["head"].content_digest,
        "live_certification_certificate_locator": lc["certificate"].to_dict(), "certified_fingerprint_digest": lc["fp"],
        "legacy_seam_release_locator": lc["release"].to_dict(),
        "resolved_input_locator_set": [x.to_dict() for x in sort_artifact_locators(inputs, field_name="inputs")], **G4_ID,
        "gate4_freshness_profile_locator": profile.to_dict(), "gate4_freshness_profile_digest": profile.content_digest,
        "clock_attestation_locator": _clock(env, "g4-clk", 80).to_dict(), "verified_at_utc": _at(80),
        "valid_until_utc": compute_gate4_valid_until_utc(_at(80), up.CERT_UNTIL), "verification_status": "PASS"}, "gate4_verifier")


def seed_cutover(env: up.Env) -> None:
    lc, act, cons, g4 = env.locs, env.locs["activation_model"], env.locs["cons"], env.locs["g4"]
    rb = up.consumer_readback(env, _at(95), _clock(env, "fresh-rb", 95))
    shared = {"migration_run_context_locator": lc["run"].to_dict(), "gate4_verification_record_locator": g4.to_dict(),
              "gate4_verification_record_digest": g4.content_digest, "tripartite_cutover_digest": lc["target"].tripartite_digest,
              "tenant_ref": act.tenant_ref, "binding_ref": act.binding_ref, "consumer_repository": act.consumer_repository,
              "consumer_commit_sha": act.consumer_commit_sha, "consumer_feature_flag_contract_locator": cons["ff_loc"].to_dict(),
              "ibvi_ads_delegation_contract_locator": cons["del_loc"].to_dict(), "consumer_deployment_readback_locator": rb.to_dict(),
              "consumer_deployment_readback_digest": rb.content_digest, "flag_key": act.flag_key, "routing_target": act.routing_target,
              "live_certification_head_locator": lc["head"].to_dict(), "live_certification_head_epoch": 1,
              "live_certification_head_digest": lc["head"].content_digest, "certified_fingerprint_digest": lc["fp"]}
    result = env.sign({"$schema": "smart_ads/cutover_execution_result/v1", "cutover_result_id": "cutover-s15", **shared,
                       "reservation_clock_attestation_locator": _clock(env, "cut-res", 91).to_dict(),
                       "reservation_observed_head_locator": lc["head"].to_dict(), "reservation_observed_certificate_locator": lc["certificate"].to_dict(),
                       "pre_io_observed_head_locator": lc["head"].to_dict(), "pre_io_clock_attestation_locator": _clock(env, "cut-pre", 100).to_dict(),
                       "pre_io_observed_certificate_locator": lc["certificate"].to_dict(), "effective_cutover_at_utc": _at(100),
                       "cutover_status": "cutover_completed"}, "cutover_executor")
    g4_doc = env.store.get_json_artifact(g4)
    target = {"subject_kind": "cutover_target", **shared, **{k: g4_doc[k] for k in (
        "manifest_locator", "manifest_digest", "manifest_validation_record_locator", "manifest_validation_record_digest", "legacy_seam_release_locator",
        "live_certification_certificate_locator")}, "readiness_attestation_locator": lc["att"].to_dict(),
        "readiness_attestation_digest": lc["att"].content_digest, "readiness_attestation_effect_proof_locator": lc["att_proof"].to_dict(),
        "readiness_attestation_effect_proof_digest": lc["att_proof"].content_digest, "gate4_valid_until_utc": g4_doc["valid_until_utc"],
        "legacy_seam_release_digest": lc["release"].content_digest, "live_certification_certificate_valid_until_utc": up.CERT_UNTIL}
    preds = [lc["manifest"], lc["record"], lc["att"], lc["att_proof"], g4, lc["release"]]
    lc["cut_proof"], lc["cut"] = up.effect_chain(env, ("cutover_execution", "cutover_effect_proof", "cut"), target, preds, result,
                                                 tuple(_at(s) for s in CUT_T), up.s15_roles("cutover_executor", "cutover_authorizer"))


@dataclass(frozen=True)
class S15PassWorld:
    """Immutable handle on the seeded stub-free store; `params_for` yields the pinned worker params of each CLI command."""
    root: Path
    registry_loc: ArtifactLocator
    key_ids: Mapping[str, str]
    locs: Mapping[str, ArtifactLocator]
    replay: Mapping[str, Any]
    resolved: Mapping[str, Any]

    @property
    def registry_digest(self) -> str:
        return self.registry_loc.content_digest

    def _pins(self, cmd: str) -> dict[str, Any]:
        roles = S15_ALL_ROLE_KEYS if cmd in ("verify-gate4-verification", "verify-cutover-execution") else S15_MANIFEST_ROLE_KEYS
        ids = self.key_ids
        return {"role_key_ids": {r: ids[r] for r in roles}, "cert_7b_role_key_ids": {r: ids[r] for r in S15_CERT_7B_ROLE_KEYS},
                "rollback_role_key_ids": {r: ids[r if r in up.SHARED_ROLLBACK else f"rb_{r}"] for r in ROLLBACK_ROLE_KEYS},
                "shadow_operator_key_ids": {up.OPERATOR: ids["shadow_operator"]},
                "shadow_effect_key_ids": {slot: ids[name] for slot, name in up.SHADOW_EFFECT.items()}, "expected_clock_key_id": ids["clock"]}

    def params_for(self, cmd: str) -> dict[str, Any]:
        lc = {name: loc.to_dict() for name, loc in self.locs.items()}
        identity = {"binary_digest": IDENTITY[0], "build_digest": IDENTITY[1], "source_digest": IDENTITY[2],
                    "profile_inventory_digest": compute_profile_inventory_digest()}
        params = {"replay": dict(self.replay), "resolved_live_certification": dict(self.resolved), "expected_validator_identity": identity,
                  **self._pins(cmd)}
        specific = {"verify-manifest-validation": {"validation_record_locator": lc["record"]},
                    "verify-readiness-attestation": {"attestation_locator": lc["att"], "effect_proof_locator": lc["att_proof"]},
                    "verify-gate4-verification": {"gate4_record_locator": lc["g4"], "expected_gate4_verifier_identity": dict(G4_ID)},
                    "verify-cutover-execution": {"cutover_result_locator": lc["cut"], "effect_proof_locator": lc["cut_proof"],
                                                 "expected_gate4_verifier_identity": dict(G4_ID)}}
        return {**params, **specific[cmd]}


def _replay(env: up.Env) -> dict[str, Any]:
    lc, cons, b64 = env.locs, env.locs["cons"], lambda raw: base64.b64encode(raw).decode("ascii")
    return {"expected_active_decomposition_head_locator": lc["dm_head"].to_dict(), "wheel_boundary_report_locator": lc["can"]["bound_loc"].to_dict(),
            "seam_raw_bytes_b64": b64(lc["seam_bytes"]), "conductor_raw_bytes_b64": b64(cons["cond_bytes"]),
            "adapter_raw_bytes_b64": b64(cons["adp_bytes"]), "feature_flag_raw_bytes_b64": b64(cons["flag_bytes"]),
            "cert_7b_algorithm_digests": dict(up.ALGOS)}


def seed_s15_pass_world(tmp: Path) -> S15PassWorld:
    """Seed the complete stub-free signed world under `tmp/store` and return its immutable handle."""
    env = up.seed_upstream(tmp)
    for seed in (seed_s14, seed_manifest_and_validation, seed_attestation, seed_gate4, seed_cutover):
        seed(env)
    locs = {k: env.locs[k] for k in ("record", "att", "att_proof", "g4", "cut", "cut_proof", "manifest")}
    return S15PassWorld(env.root, env.reg, {name: key.key_id for name, key in env.keys.items()}, locs, _replay(env),
                        up.resolved_live_certification(env))


__all__ = ["CLI_COMMANDS", "G4_ID", "VERIFIED", "S15PassWorld", "seed_s15_pass_world"]
