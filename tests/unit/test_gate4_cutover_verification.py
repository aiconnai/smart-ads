"""Subproject 15 Wave 3A: readiness attestation, Gate-4 verification record and cutover execution verifiers.

Reuses the real signed 19-slot S15 world of `test_readiness_manifest_verification` (and its upstream stubs) and layers
real Ed25519-signed readiness-attestation, Gate-4 and cutover artifacts on top, signed by the 4 extra Gate-4 / cutover
roles. Only the consumer deployment readback replay is stubbed; its clock / staleness check is the real one.
"""
from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import replace
import functools
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

import smart_ads.application as app
from smart_ads.application import consumer_verification as cv
from smart_ads.application import gate4_cutover_verification as g4
from smart_ads.application import readiness_attestation_verification as rav
from smart_ads.application import readiness_manifest_slots as rms
from smart_ads.application import readiness_manifest_verification as rmv
from smart_ads.application.predecessor_validators import _load_verified_p1_model
from smart_ads.contracts.consumer import ConsumerDeploymentReadback
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord
from smart_ads.contracts.effects import EffectProof, ExecutionReceipt, sort_artifact_locators
from smart_ads.contracts.gate4_cutover import CutoverExecutionResult, Gate4FreshnessProfile, Gate4VerificationRecord
from smart_ads.contracts.gate4_cutover import compute_gate4_valid_until_utc
from smart_ads.contracts.jcs import ArtifactLocator
from smart_ads.contracts.readiness_attestation import ReadinessAttestation, ReadinessAttestationPayload
from smart_ads.contracts.shadow_proof_set import ShadowModeActivationResult
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.unit import test_readiness_manifest_verification as rmt
from tests.unit import test_rollback_verification as rbt
from tools.governance import p1 as gov_p1

world, stubs = rmt.world, rmt.stubs  # the signed 19-slot S15 world and its upstream stubs (rebuilt with our `keys`)
_expect, _raises, _sign = rmt._expect, rmt._raises, rmt._sign
SIGNERS = (*rmt.SIGNERS, *g4.S15_GATE4_CUTOVER_ROLE_KEYS)
RUN, SHA, T0, CERT_UNTIL = rmt.RUN, rmt.SHA, rbt.T0, "2026-12-31T00:00:00Z"
G4_ID = g4.ExpectedGate4VerifierIdentity("sha256:" + "4" * 64, "sha256:" + "5" * 64)
ATT_T = (72, 600, 73, 75, 76, 77)  # issued, valid_until, reserved, executed, consumed, verified (seconds after T0)
CUT_T = {"issued": 90, "reserved": 91, "res_clk": 91, "pre_clk": 100, "effective": 100, "executed": 101, "captured": 95}
_FILES = (Path(rav.__file__), Path(g4.__file__), Path(__file__))


def _at(seconds: float) -> str:
    return rbt._iso(T0 + int(seconds * 1000))


def _clock(w: SimpleNamespace, tag: str, seconds: float) -> ArtifactLocator:
    return rbt._clk(w.rw, tag, T0 + int(seconds * 1000))


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    directory, out = tmp_path_factory.mktemp("s15_gate4_keys"), {}
    for name in SIGNERS:
        pem = directory / f"{name}.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem)], check=True, capture_output=True)
        raw32 = gov_p1.raw_public_key_from_pem(pem)
        out[name] = rbt._Key(pem, raw32, gov_p1.key_id_for(raw32))
    return out


def _effect(w: SimpleNamespace, spec: tuple[str, str, str, str, str], subject: dict[str, Any], preds: list[ArtifactLocator],
            result: ArtifactLocator | Callable[[ArtifactLocator, ArtifactLocator], ArtifactLocator], at: tuple[float, ...],
            nonce: str | None = None) -> tuple[ArtifactLocator, ArtifactLocator]:
    """Signed auth -> reservation -> [result] -> execution -> consumption -> effect proof; returns ``(proof, result)``."""
    action, slot, tag, authorizer, executor = spec
    t, base = tuple(_at(s) for s in at), {"migration_run_context_locator": RUN, "action": action, "dag_slot": slot}
    link: dict[str, Any] = {"single_use_nonce": nonce or f"nonce-{tag}-0001"}
    auth = _sign(w, {"$schema": AuthorizationReceipt.SCHEMA, **base, **link, "authorization_id": f"auth:{tag}", "subject": subject,
                     "parameters_digest": SHA, "approving_principal_ref": "principal:ops-02", "issued_at_utc": t[0],
                     "valid_until_utc": t[1], "predecessor_locators": [p.to_dict() for p in sort_artifact_locators(preds, field_name="p")]},
                 authorizer)
    link["authorization_locator"] = auth
    resv = _sign(w, {"$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "subject": subject, "reservation_id": f"resv:{tag}",
                     "authorization_receipt_digest": auth.content_digest, "reservation_status": "consumed", "in_doubt_reason": None,
                     "reserved_at_utc": t[2]}, "reservation_service")
    res = result(auth, resv) if callable(result) else result
    exe = _sign(w, {"$schema": ExecutionReceipt.SCHEMA, **base, **link, "subject": subject, "execution_id": f"exec:{tag}",
                    "reservation_locator": resv, "execution_status": "succeeded", "action_result_locator": res, "executed_at_utc": t[3]}, executor)
    cons = _sign(w, {"$schema": AuthorizationConsumptionRecord.SCHEMA, **base, **link, "consumption_id": f"cons:{tag}",
                     "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv, "execution_locator": exe,
                     "consumption_status": "consumed", "consumed_at_utc": t[4]}, "consumption_ledger")
    proof = _sign(w, {"$schema": EffectProof.SCHEMA, **base, "effect_proof_id": f"proof:{tag}", "authorization_locator": auth,
                      "reservation_locator": resv, "execution_locator": exe, "consumption_locator": cons, "action_result_locator": res,
                      "verified_at_utc": t[5]}, "readiness_builder")
    return proof, res


def _digests(vm: rmv.VerifiedMigrationManifest, rec: ArtifactLocator) -> dict[str, Any]:
    return {"migration_run_context_locator": RUN, "manifest_locator": vm.manifest_locator, "manifest_digest": vm.manifest_identity_digest,
            "manifest_validation_record_locator": rec, "manifest_validation_record_digest": rec.content_digest,
            "resolved_graph_digest": vm.resolved_graph_digest, "tripartite_equality_digest": vm.tripartite_equality_digest,
            "effect_proof_set_digest": vm.effect_proof_set_digest}


def _attest(w: SimpleNamespace, s: SimpleNamespace, *, tag: str = "att", validation_pred: ArtifactLocator | None = None,
            payload_over: dict[str, Any] | None = None) -> SimpleNamespace:
    common = _digests(s.vm, s.rec)
    payload = _sign(w, {"$schema": ReadinessAttestationPayload.SCHEMA, "payload_id": f"payload-{tag}", **common,
                        "finalized_at_utc": _at(71), "payload_status": "ready_for_attestation", **(payload_over or {})}, "readiness_validator")
    subject = {"subject_kind": "readiness_attestation_target", **{k: v.to_dict() if isinstance(v, ArtifactLocator) else v for k, v in common.items()},
               "readiness_attestation_payload_locator": payload.to_dict(), "readiness_attestation_payload_digest": payload.content_digest}

    def attestation(auth: ArtifactLocator, resv: ArtifactLocator) -> ArtifactLocator:
        return _sign(w, {"$schema": ReadinessAttestation.SCHEMA, "payload_locator": payload, "payload_digest": payload.content_digest,
                         "authorization_locator": auth, "reservation_locator": resv, "attested_at_utc": _at(74), "decision": "ready"},
                     "readiness_attestor")

    spec = ("readiness_attestation_sign", "readiness_attestation_effect_proof", tag, "readiness_authorizer", "readiness_attestation_executor")
    proof, att = _effect(w, spec, subject, [payload, s.vm.manifest_locator, validation_pred or s.rec], attestation, ATT_T)
    return SimpleNamespace(proof=proof, att=att, payload=payload, nonce=f"nonce-{tag}-0001")


def _gate4(w: SimpleNamespace, s: SimpleNamespace, a: SimpleNamespace, *, tag: str = "g4", at: float = 80,
           signer: str = "gate4_verifier", **over: Any) -> ArtifactLocator:
    common = {k: v for k, v in _digests(s.vm, s.rec).items()}
    inputs = (RUN, s.vm.manifest_locator, s.rec, a.payload, a.att, a.proof, w.head, w.certificate, w.r_loc, s.profile)
    return _sign(w, {
        "$schema": Gate4VerificationRecord.SCHEMA, "verification_id": f"verification-{tag}", **common,
        "readiness_attestation_payload_locator": a.payload, "readiness_attestation_locator": a.att,
        "readiness_attestation_effect_proof_locator": a.proof, "live_certification_head_locator": w.head, "live_certification_head_epoch": 1,
        "live_certification_head_digest": w.head.content_digest, "live_certification_certificate_locator": w.certificate,
        "certified_fingerprint_digest": w.fp, "legacy_seam_release_locator": w.r_loc,
        "resolved_input_locator_set": [x.to_dict() for x in sort_artifact_locators(inputs, field_name="inputs")],
        "verifier_build_digest": G4_ID.verifier_build_digest, "verifier_profile_digest": G4_ID.verifier_profile_digest,
        "gate4_freshness_profile_locator": s.profile, "gate4_freshness_profile_digest": s.profile.content_digest,
        "clock_attestation_locator": _clock(w, f"{tag}-clk", at), "verified_at_utc": _at(at),
        "valid_until_utc": compute_gate4_valid_until_utc(_at(at), CERT_UNTIL), "verification_status": "PASS", **over}, signer)


def _readback(w: SimpleNamespace, captured: float, tag: str) -> ArtifactLocator:
    rb = ConsumerDeploymentReadback.from_dict(w.store.get_json_artifact(w.rw.locs["readback"]), require_signed=True)
    fresh = replace(rb, captured_at_utc=_at(captured), clock_attestation_locator=_clock(w, f"{tag}-rb", captured),
                    capture_replay_digest="", integrity=None)
    return _sign(w, fresh.to_dict(), "clock")


def _cutover(w: SimpleNamespace, s: SimpleNamespace, *, g4_loc: ArtifactLocator | None = None, tag: str = "cut",
             t: dict[str, float] | None = None, nonce: str | None = None, preds: list[ArtifactLocator] | None = None,
             authorizer: str = "cutover_authorizer", readback: ArtifactLocator | None = None, **over: Any) -> tuple[ArtifactLocator, ArtifactLocator]:
    tt, a, gate4 = {**CUT_T, **(t or {})}, s.att, g4_loc or s.g4
    rb, act = readback or s.readback, s.activation
    shared = {"migration_run_context_locator": RUN, "gate4_verification_record_locator": gate4, "gate4_verification_record_digest": gate4.content_digest,
              "tripartite_cutover_digest": s.vm.tripartite_equality_digest, "tenant_ref": act.tenant_ref, "binding_ref": act.binding_ref,
              "consumer_repository": act.consumer_repository, "consumer_commit_sha": act.consumer_commit_sha,
              "consumer_feature_flag_contract_locator": w.rw.locs["flag"], "ibvi_ads_delegation_contract_locator": w.rw.locs["delegation"],
              "consumer_deployment_readback_locator": rb, "consumer_deployment_readback_digest": rb.content_digest, "flag_key": act.flag_key,
              "routing_target": act.routing_target, "live_certification_head_locator": w.head, "live_certification_head_epoch": 1,
              "live_certification_head_digest": w.head.content_digest, "certified_fingerprint_digest": w.fp}
    result = _sign(w, {"$schema": CutoverExecutionResult.SCHEMA, "cutover_result_id": f"cutover-{tag}", **shared,
                       "reservation_clock_attestation_locator": _clock(w, f"{tag}-res", tt["res_clk"]), "reservation_observed_head_locator": w.head,
                       "reservation_observed_certificate_locator": w.certificate, "pre_io_observed_head_locator": w.head,
                       "pre_io_clock_attestation_locator": _clock(w, f"{tag}-pre", tt["pre_clk"]), "pre_io_observed_certificate_locator": w.certificate,
                       "effective_cutover_at_utc": _at(tt["effective"]), "cutover_status": "cutover_completed", **over}, "cutover_executor")
    g4_doc = w.store.get_json_artifact(gate4)
    target = {"subject_kind": "cutover_target", **{k: v.to_dict() if isinstance(v, ArtifactLocator) else v for k, v in shared.items()},
              **{k: g4_doc[k] for k in ("manifest_locator", "manifest_digest", "manifest_validation_record_locator", "manifest_validation_record_digest",
                                        "legacy_seam_release_locator", "live_certification_certificate_locator")},
              "readiness_attestation_locator": a.att.to_dict(), "readiness_attestation_digest": a.att.content_digest,
              "readiness_attestation_effect_proof_locator": a.proof.to_dict(), "readiness_attestation_effect_proof_digest": a.proof.content_digest,
              "gate4_valid_until_utc": g4_doc["valid_until_utc"], "legacy_seam_release_digest": w.r_loc.content_digest,
              "live_certification_certificate_valid_until_utc": CERT_UNTIL}
    at = (tt["issued"], 600, tt["reserved"], tt["executed"], tt["executed"] + 1, tt["executed"] + 2)
    default_preds = [s.vm.manifest_locator, s.rec, a.att, a.proof, gate4, w.r_loc]
    spec = ("cutover_execution", "cutover_effect_proof", tag, authorizer, "cutover_executor")
    return _effect(w, spec, target, preds or default_preds, result, at, nonce)


def _build_s15(w: SimpleNamespace) -> SimpleNamespace:
    vm = rmt._verify_manifest(w)
    s = SimpleNamespace(vm=vm, rec=rmt._record(w, vm))
    s.profile = _sign(w, {"$schema": Gate4FreshnessProfile.SCHEMA, "profile_id": "gate4-profile-1", "policy_owner": "principal:gate4-owner",
                          "maximum_age_seconds": 300, "maximum_clock_uncertainty_ms": 1000, "maximum_cutover_dispatch_deadline_seconds": 60,
                          "valid_until_derivation_rule": "min(verified_at_utc + 300s, certificate.valid_until_utc)",
                          "issued_at_utc": "2026-12-01T00:00:00Z", "valid_until_utc": "2026-12-02T00:00:00Z"}, "gate4_policy_owner")
    s.activation = ShadowModeActivationResult.from_dict(w.store.get_json_artifact(w.rw.locs["activation"]), require_signed=True)
    s.readback, s.att = _readback(w, CUT_T["captured"], "fresh"), _attest(w, s)
    s.g4 = _gate4(w, s, s.att)
    s.cut_proof, s.cut_result = _cutover(w, s)
    return s


def _readback_stub(cfg: SimpleNamespace, locator: ArtifactLocator, **kw: Any) -> ConsumerDeploymentReadback:
    """Loads the signed readback and runs the real clock / staleness check against the pre-I/O evaluation clock."""
    cfg.__dict__.setdefault("readback_calls", []).append(kw)
    sig = {"signature_verifier": kw["signature_verifier"], "require_signed": kw["require_signed"]}
    rb = _load_verified_p1_model(kw["store"], locator, ConsumerDeploymentReadback, label="readback", **sig)
    clk, ev = (_load_verified_p1_model(kw["store"], loc, ClockAttestation, label="clock", **sig)
               for loc in (rb.clock_attestation_locator, kw["evaluation_clock_attestation"]))
    cv._verify_readback_clock_and_age(clk, rb.captured_at_utc, max_clock_uncertainty_ms=kw["max_clock_uncertainty_ms"],
                                      max_capture_age_seconds=kw["max_capture_age_seconds"], eval_clock=ev)
    return rb


@pytest.fixture
def s15(world: SimpleNamespace, stubs: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    monkeypatch.setattr(g4, "verify_consumer_deployment_readback", functools.partial(_readback_stub, stubs))
    if not hasattr(world, "s15"):
        world.s15 = _build_s15(world)
    world.s15.cfg = stubs
    return world.s15


def _pins(w: SimpleNamespace, roles: tuple[str, ...] = g4.S15_ALL_ROLE_KEYS, **over: Any) -> dict[str, Any]:
    identity = rmv.ExpectedValidatorIdentity(*rmt.IDENTITY, rmv.compute_profile_inventory_digest())
    return {**rmt._pins(w), "role_key_ids": {r: w.keys[r].key_id for r in roles}, "expected_validator_identity": identity, **over}


def _verify_att(w: SimpleNamespace, a: SimpleNamespace, **over: Any) -> rav.VerifiedReadinessAttestation:
    return rav.verify_readiness_attestation(effect_proof_locator=a.proof, attestation_locator=a.att,
                                            **_pins(w, rms.S15_MANIFEST_ROLE_KEYS, **over))


def _verify_g4(w: SimpleNamespace, record: ArtifactLocator, **over: Any) -> g4.VerifiedGate4Record:
    return g4.verify_gate4_verification_record(gate4_record_locator=record, **_pins(w, **{"expected_gate4_verifier_identity": G4_ID, **over}))


def _verify_cut(w: SimpleNamespace, chain: tuple[ArtifactLocator, ArtifactLocator], **over: Any) -> g4.VerifiedCutoverExecution:
    return g4.verify_cutover_execution_result(effect_proof_locator=chain[0], cutover_result_locator=chain[1],
                                              **_pins(w, **{"expected_gate4_verifier_identity": G4_ID, **over}))


def _outer(w: SimpleNamespace, seconds: float, tag: str) -> ClockAttestation:
    return rbt._outer(w.rw, T0 + int(seconds * 1000), 10, tag)


# ------------------------------------------------------------------ happy paths


def test_attestation_gate4_and_cutover_verify_end_to_end(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    att = _verify_att(world, s15.att, clock=_outer(world, 78, "att-outer"))
    _expect(att.attestation_locator == s15.att.att and att.payload_locator == s15.att.payload, "attestation + payload bound")
    _expect(att.validation.record_locator == s15.rec and att.manifest.manifest_locator == world.manifest, "validation re-verified")
    _expect(att.authorization_nonce == s15.att.nonce and att.role_keys_pinned and att.clock_upper_us is not None, "nonce + pins")
    gate4 = _verify_g4(world, s15.g4)
    _expect(gate4.non_authorizing is True and gate4.record_locator == s15.g4, "Gate-4 record is non-authorizing")
    _expect(gate4.valid_until_us == gate4.verified_at_us + 300_000_000 < gate4.cert_valid_until_us, "TTL = verified + 300s < cert")
    _expect(gate4.attestation.effect_proof_locator == s15.att.proof, "attestation independently re-verified")
    cut = _verify_cut(world, (s15.cut_proof, s15.cut_result), clock=_outer(world, 110, "cut-outer"),
                      previous_clock=_outer(world, 105, "cut-prev"))
    _expect(cut.result_locator == s15.cut_result and cut.gate4.record_locator == s15.g4, "cutover bound to the Gate-4 record")
    _expect(cut.deployment_readback.locator() == s15.readback and cut.reservation_clock != cut.pre_io_clock, "fresh readback, 2 clocks")
    call = s15.cfg.readback_calls[-1]
    pre_io = CutoverExecutionResult.from_dict(world.store.get_json_artifact(s15.cut_result)).pre_io_clock_attestation_locator
    _expect(call["evaluation_clock_attestation"] == pre_io, "readback evaluated at the pre-I/O clock")
    _expect(call["max_capture_age_seconds"] == 300 and call["max_clock_uncertainty_ms"] == 1000, "Gate-4 readback policy")


# ------------------------------------------------------------------ readiness attestation negatives


def test_attestation_wrong_predecessor_set_fails_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    other = rbt._dummy("smart_ads/manifest_validation_record/v1", "other-validation")
    bad = _attest(world, s15, tag="att-preds", validation_pred=other)
    _raises("missing exact smart_ads/manifest_validation_record/v1", lambda: _verify_att(world, bad))


def test_attestation_digest_parity_and_chronology_fail_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    drift = _attest(world, s15, tag="att-graph", payload_over={"resolved_graph_digest": SHA})
    _raises("readiness_attestation_payload.resolved_graph_digest", lambda: _verify_att(world, drift))
    early = _attest(world, s15, tag="att-early", payload_over={"finalized_at_utc": _at(69)})
    _raises("precedes manifest_validation_record.validated_at_utc (M9", lambda: _verify_att(world, early))


def test_attestation_outer_clock_bounds_and_monotonicity(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    _raises("later than max_verified_at_utc_us", lambda: _verify_att(world, s15.att, clock=_outer(world, 76.5, "att-early")))
    _raises("regresses", lambda: _verify_att(world, s15.att, clock=_outer(world, 78, "att-now"), previous_clock=_outer(world, 79, "att-later")))
    _raises("previous_clock: requires clock", lambda: _verify_att(world, s15.att, previous_clock=_outer(world, 78, "att-now")))


# ------------------------------------------------------------------ Gate-4 negatives


def test_gate4_valid_until_derivation_and_short_certificate(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    short = _gate4(world, s15, s15.att, tag="g4-ttl", valid_until_utc=_at(280))
    _raises("gate4_verification_record.valid_until_utc", lambda: _verify_g4(world, short))
    # A certificate expiring within 300s caps the TTL at the certificate instant (min rule, M7).
    _expect(compute_gate4_valid_until_utc(_at(80), "2026-12-01T12:03:00Z") == "2026-12-01T12:03:00.000000Z", "cert-capped TTL")
    _expect(compute_gate4_valid_until_utc(_at(80), CERT_UNTIL) == _at(380), "300s TTL")
    stale = _gate4(world, s15, s15.att, tag="g4-early", at=76.995)  # clock upper 77.005 covers the proof; instant does not
    _raises("precedes readiness_attestation_effect_proof.verified_at_utc", lambda: _verify_g4(world, stale))


def test_gate4_verifier_must_be_independent_of_readiness_roles(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    roles = {r: world.keys[r].key_id for r in g4.S15_ALL_ROLE_KEYS}
    _raises("pairwise distinct", lambda: _verify_g4(world, s15.g4, role_key_ids={**roles, "gate4_verifier": roles["readiness_validator"]}))
    _raises("pairwise distinct", lambda: _verify_g4(world, s15.g4, role_key_ids={**roles, "cutover_authorizer": roles["readiness_authorizer"]}))
    by_validator = _gate4(world, s15, s15.att, tag="g4-validator", signer="readiness_validator")
    _raises("role_key_ids['gate4_verifier']", lambda: _verify_g4(world, by_validator))
    _raises("independent of the readiness_validator signer",
            lambda: _verify_g4(world, by_validator, role_key_ids=None, allow_unpinned=True))
    _raises("must pin exactly", lambda: _verify_g4(world, s15.g4, role_key_ids={r: roles[r] for r in rms.S15_MANIFEST_ROLE_KEYS}))


def test_gate4_verifier_identity_and_outer_clock(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    wrong = g4.ExpectedGate4VerifierIdentity(SHA, G4_ID.verifier_profile_digest)
    _raises("gate4_verification_record.verifier_build_digest", lambda: _verify_g4(world, s15.g4, expected_gate4_verifier_identity=wrong))
    _raises("expected_gate4_verifier_identity: required", lambda: _verify_g4(world, s15.g4, expected_gate4_verifier_identity=None))
    _raises("later than the caller clock upper bound", lambda: _verify_g4(world, s15.g4, clock=_outer(world, 79, "g4-outer")))


# ------------------------------------------------------------------ cutover negatives


def test_cutover_reusing_attestation_authorization_fails_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    reused = _cutover(world, s15, tag="cut-nonce", nonce=s15.att.nonce)
    _raises("reuses the readiness attestation nonce", lambda: _verify_cut(world, reused))
    same_human = _cutover(world, s15, tag="cut-human", authorizer="readiness_authorizer")
    _raises("authorization.integrity.key_id", lambda: _verify_cut(world, same_human))
    _raises("independent of the readiness_authorizer signer", lambda: _verify_cut(world, same_human, role_key_ids=None, allow_unpinned=True))


def test_cutover_wrong_predecessor_set_fails_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    other = rbt._dummy(Gate4VerificationRecord.SCHEMA, "other-gate4")
    preds = [s15.vm.manifest_locator, s15.rec, s15.att.att, s15.att.proof, other, world.r_loc]
    _raises("missing exact smart_ads/gate4_verification_record/v1", lambda: _verify_cut(world, _cutover(world, s15, tag="cut-preds", preds=preds)))


def test_expired_gate4_and_dispatch_deadline_fail_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    late = {"issued": 375, "reserved": 381, "res_clk": 381, "pre_clk": 385, "effective": 385, "executed": 386, "captured": 383}
    expired = _cutover(world, s15, tag="cut-expired", t=late, readback=_readback(world, 383, "late"))
    _raises("reservation_boundary: clock upper bound exceeds gate4_verification_record.valid_until_utc", lambda: _verify_cut(world, expired))
    slow = _cutover(world, s15, tag="cut-slow", t={"pre_clk": 160, "effective": 160, "executed": 161})
    _raises("exceeds maximum_cutover_dispatch_deadline_seconds", lambda: _verify_cut(world, slow))


def test_clock_monotonicity_reversal_fails_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    reversed_ = _cutover(world, s15, tag="cut-reverse", t={"pre_clk": 90.5, "effective": 90.5})
    _raises("regresses relative to previous_clock", lambda: _verify_cut(world, reversed_))


@pytest.mark.parametrize("field, fragment", [
    ("reservation_observed_head_locator", "reservation_boundary.head"),
    ("reservation_observed_certificate_locator", "reservation_boundary.certificate"),
    ("pre_io_observed_head_locator", "pre_io_boundary.head"),
    ("pre_io_observed_certificate_locator", "pre_io_boundary.certificate"),
])
def test_boundary_head_and_certificate_drift_fails_closed(world: SimpleNamespace, s15: SimpleNamespace, field: str, fragment: str) -> None:
    drifted = rmt._head(world, published_at_utc="2026-11-29T00:03:00Z") if "head" in field else \
        rbt._dummy("smart_ads/live_certification_certificate/v1", "drifted")
    _raises(fragment, lambda: _verify_cut(world, _cutover(world, s15, tag=f"cut-{field[:12]}", **{field: drifted})))


def test_stale_or_unbound_consumer_readback_fails_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    stale = _cutover(world, s15, tag="cut-stale", readback=_readback(world, -300, "stale"))
    _raises("stale readback relative to evaluation clock", lambda: _verify_cut(world, stale))
    other_rb = _readback(world, 96, "other")
    unbound = _cutover(world, s15, tag="cut-unbound", consumer_deployment_readback_locator=other_rb,
                       consumer_deployment_readback_digest=other_rb.content_digest)
    _raises("consumer_deployment_readback_locator", lambda: _verify_cut(world, unbound))


def test_cutover_outer_clock_upper_bound(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    _raises("later than max_verified_at_utc_us", lambda: _verify_cut(world, (s15.cut_proof, s15.cut_result), clock=_outer(world, 102, "cut-early")))


# ------------------------------------------------------------------ module hygiene


def test_module_budgets_no_asserts_and_exports() -> None:
    for path in _FILES:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        _expect(len(source.splitlines()) <= 550, f"{path.name}: more than 550 lines")
        _expect(not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), f"{path.name}: contains assert")
        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        _expect(all(n.end_lineno is not None and n.end_lineno - n.lineno + 1 <= 49 for n in functions), f"{path.name}: function > 49 lines")
    for module in (rav, g4):
        _expect(list(module.__all__) == sorted(set(module.__all__)), f"{module.__name__}: __all__ must be sorted and unique")
        _expect(all(hasattr(module, name) for name in module.__all__), f"{module.__name__}: dangling export")
    _expect(list(app.__all__) == sorted(set(app.__all__)), "smart_ads.application.__all__ must be sorted and unique")
    for module in (rms, rmv, rav, g4):
        _expect(all(name in app.__all__ and getattr(app, name) is getattr(module, name) for name in module.__all__),
                f"{module.__name__}: not re-exported by smart_ads.application")
    _expect(len(g4.S15_ALL_ROLE_KEYS) == len(set(g4.S15_ALL_ROLE_KEYS)) == 16, "16 distinct S15 roles")
