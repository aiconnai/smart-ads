"""Subproject 15 Wave 3A: readiness attestation, Gate-4 verification record and cutover execution verifiers.

Reuses the real signed 19-slot S15 world of `test_readiness_manifest_verification` (and its upstream stubs) and layers
real Ed25519-signed readiness-attestation, Gate-4 and cutover artifacts on top, signed by the 4 extra Gate-4 / cutover
roles. Only the consumer deployment readback replay is stubbed; its clock / staleness check is the real one. A second
world whose live certificate expires at T0+95s (sharing the store) exercises the short-certificate caps (Spec M2).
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
RUN, SHA, T0, CERT_UNTIL, SHORT_UNTIL = rmt.RUN, rmt.SHA, rbt.T0, rmt.CERT_UNTIL, "2026-12-01T12:01:35Z"  # short = T0 + 95 s
G4_ID = g4.ExpectedGate4VerifierIdentity("sha256:" + "4" * 64, "sha256:" + "5" * 64)
ATT_T = (72, 600, 73, 75, 76, 77)  # issued, valid_until, reserved, executed, consumed, verified (seconds after T0)
CUT_T = {"issued": 90, "reserved": 91, "res_clk": 91, "pre_clk": 100, "effective": 100, "executed": 101, "captured": 95}
_FILES = (Path(rav.__file__), Path(g4.__file__), Path(__file__))


def _at(seconds: float) -> str:
    return rbt._iso(T0 + round(seconds * 1000))


def _clock(w: SimpleNamespace, tag: str, seconds: float, unc: int | None = None) -> ArtifactLocator:
    return rbt._clk(w.rw, tag, T0 + round(seconds * 1000), unc)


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
           signer: str = "gate4_verifier", profile: ArtifactLocator | None = None, **over: Any) -> ArtifactLocator:
    common, profile = _digests(s.vm, s.rec), profile or s.profile
    inputs = (RUN, s.vm.manifest_locator, s.rec, a.payload, a.att, a.proof, over.get("live_certification_head_locator", w.head), w.certificate,
              w.r_loc, profile)
    return _sign(w, {
        "$schema": Gate4VerificationRecord.SCHEMA, "verification_id": f"verification-{tag}", **common,
        "readiness_attestation_payload_locator": a.payload, "readiness_attestation_locator": a.att,
        "readiness_attestation_effect_proof_locator": a.proof, "live_certification_head_locator": w.head, "live_certification_head_epoch": 1,
        "live_certification_head_digest": w.head.content_digest, "live_certification_certificate_locator": w.certificate,
        "certified_fingerprint_digest": w.fp, "legacy_seam_release_locator": w.r_loc,
        "resolved_input_locator_set": [x.to_dict() for x in sort_artifact_locators(inputs, field_name="inputs")],
        "verifier_build_digest": G4_ID.verifier_build_digest, "verifier_profile_digest": G4_ID.verifier_profile_digest,
        "gate4_freshness_profile_locator": profile, "gate4_freshness_profile_digest": profile.content_digest,
        "clock_attestation_locator": _clock(w, f"{tag}-clk", at), "verified_at_utc": _at(at),
        "valid_until_utc": compute_gate4_valid_until_utc(_at(at), w.cert_until), "verification_status": "PASS", **over}, signer)


def _readback(w: SimpleNamespace, captured: float, tag: str, **over: Any) -> ArtifactLocator:
    rb = ConsumerDeploymentReadback.from_dict(w.store.get_json_artifact(w.rw.locs["readback"]), require_signed=True)
    fresh = replace(rb, captured_at_utc=_at(captured), clock_attestation_locator=_clock(w, f"{tag}-rb", captured),
                    capture_replay_digest="", integrity=None, **over)
    return _sign(w, fresh.to_dict(), "clock")


def _cutover(w: SimpleNamespace, s: SimpleNamespace, *, g4_loc: ArtifactLocator | None = None, tag: str = "cut",
             t: dict[str, float] | None = None, nonce: str | None = None, preds: list[ArtifactLocator] | None = None,
             authorizer: str = "cutover_authorizer", readback: ArtifactLocator | None = None, target_over: dict[str, Any] | None = None,
             **over: Any) -> tuple[ArtifactLocator, ArtifactLocator]:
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
              "live_certification_certificate_valid_until_utc": w.cert_until, **(target_over or {})}
    at = (tt["issued"], 600, tt["reserved"], tt["executed"], tt["executed"] + 1, tt["executed"] + 2)
    default_preds = [s.vm.manifest_locator, s.rec, a.att, a.proof, gate4, w.r_loc]
    spec = ("cutover_execution", "cutover_effect_proof", tag, authorizer, "cutover_executor")
    return _effect(w, spec, target, preds or default_preds, result, at, nonce)


def _profile(w: SimpleNamespace, issued: str = "2026-12-01T00:00:00Z", until: str = "2026-12-02T00:00:00Z") -> ArtifactLocator:
    return _sign(w, {"$schema": Gate4FreshnessProfile.SCHEMA, "profile_id": "gate4-profile-1", "policy_owner": "principal:gate4-owner",
                     "maximum_age_seconds": 300, "maximum_clock_uncertainty_ms": 1000, "maximum_cutover_dispatch_deadline_seconds": 60,
                     "valid_until_derivation_rule": "min(verified_at_utc + 300s, certificate.valid_until_utc)",
                     "issued_at_utc": issued, "valid_until_utc": until}, "gate4_policy_owner")


def _build_s15(w: SimpleNamespace) -> SimpleNamespace:
    vm = rmt._verify_manifest(w)
    s = SimpleNamespace(vm=vm, rec=rmt._record(w, vm))
    s.profile = _profile(w)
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


@pytest.fixture
def short15(world: SimpleNamespace, s15: SimpleNamespace) -> SimpleNamespace:
    """The short-certificate world (store shared with ``world``) and its signed S15 chain."""
    if not hasattr(world, "s15_short"):
        short = rmt._make_world(world.keys, base=world, cert_until=SHORT_UNTIL)
        world.s15_short = SimpleNamespace(w=short, s=_build_s15(short))
    return world.s15_short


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
    _expect(cut.gate4.attestation.manifest.deployment_config_result_locator == world.dep_res, "M-2 readback tied to slot 8")
    _raises("VerifiedGate4Record.non_authorizing: must be True", lambda: replace(gate4, non_authorizing=False))


@pytest.mark.parametrize("kind", ["attestation", "gate4", "cutover"])
def test_signed_pinned_verifiers_require_resolved_live_certification(world: SimpleNamespace, s15: SimpleNamespace, kind: str) -> None:
    """M-1: no signed, pinned S15 verification without the re-resolved live certification state."""
    call = {"attestation": functools.partial(_verify_att, world, s15.att), "gate4": functools.partial(_verify_g4, world, s15.g4),
            "cutover": functools.partial(_verify_cut, world, (s15.cut_proof, s15.cut_result))}[kind]
    _raises("resolved_live_certification: required when require_signed=True and allow_unpinned=False",
            functools.partial(call, resolved_live_certification=None))
    _raises("cert_7b_role_key_ids maps: required", functools.partial(call, cert_7b_role_key_ids=None))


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


@pytest.mark.parametrize("over, fragment", [
    ({"live_certification_head_epoch": 2}, "gate4_verification_record.live_certification_head_epoch"),
    ({"manifest_digest": SHA}, "gate4_verification_record.manifest_digest"),
    ({"resolved_graph_digest": SHA}, "gate4_verification_record.resolved_graph_digest"),
    ("head", "resolved_state.head_locator"),
])
def test_gate4_record_bindings_and_head(world: SimpleNamespace, s15: SimpleNamespace, over: Any, fragment: str) -> None:
    """Spec M3: head / epoch vs the manifest chain and the binding digests."""
    if over == "head":
        head = rmt._head(world, published_at_utc="2026-11-29T00:03:00Z")  # validly signed, but not the manifest's head
        over = {"live_certification_head_locator": head, "live_certification_head_digest": head.content_digest}
    _raises(fragment, lambda: _verify_g4(world, _gate4(world, s15, s15.att, tag=f"g4-bind-{fragment[-12:]}", **over)))


@pytest.mark.parametrize("unc", [1001, 1500])
def test_clock_uncertainty_above_1000_ms_fails_closed_at_every_checkpoint(world: SimpleNamespace, s15: SimpleNamespace, unc: int) -> None:
    """Spec M3 / MINOR-2: uncertainty > 1000 ms is rejected at the Gate-4, reservation-boundary and pre-I/O-boundary clocks."""
    fragment = f"clock_attestation: uncertainty_ms {unc} exceeds configured_max_uncertainty_ms 1000"  # not a generic clock error
    _raises(fragment, lambda: _verify_g4(world, _gate4(world, s15, s15.att, tag=f"g4-unc-{unc}",
                                                       clock_attestation_locator=_clock(world, f"g4-unc-clk-{unc}", 80, unc))))
    for field, at in (("reservation_clock_attestation_locator", 91), ("pre_io_clock_attestation_locator", 100)):
        tag = f"cut-unc-{field[:3]}-{unc}"
        _raises(fragment, lambda: _verify_cut(world, _cutover(world, s15, tag=tag, **{field: _clock(world, f"{tag}-clk", at, unc)})))


def test_gate4_clock_interval_must_sit_inside_the_freshness_profile(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    """Spec m1/M3: both clock bounds (not just the instant) inside the profile window; pre-I/O capped by its valid_until."""
    verified = "2026-12-01T12:01:20Z"  # the Gate-4 instant itself: lower bound precedes issued / upper bound exceeds until
    for tag, window in (("g4-win-issued", (verified, "2026-12-02T00:00:00Z")), ("g4-win-until", ("2026-12-01T00:00:00Z", verified))):
        record = _gate4(world, s15, s15.att, tag=tag, profile=_profile(world, *window))
        _raises("outside the gate4_freshness_profile validity window", lambda: _verify_g4(world, record))
    record = _gate4(world, s15, s15.att, tag="g4-win-99", profile=_profile(world, "2026-12-01T00:00:00Z", "2026-12-01T12:01:39Z"))
    _expect(_verify_g4(world, record).record_locator == record, "Gate-4 inside a profile ending at T0+99s")
    _raises("pre_io_boundary: clock upper bound exceeds gate4_freshness_profile.valid_until_utc",
            lambda: _verify_cut(world, _cutover(world, s15, g4_loc=record, tag="cut-win-99")))


def test_short_certificate_caps_gate4_and_both_cutover_boundaries(short15: SimpleNamespace) -> None:
    """Spec M2: a certificate expiring at T0+95s caps the Gate-4 clock, both cutover boundaries and the target parity."""
    w, s = short15.w, short15.s
    gate4 = _verify_g4(w, s.g4)
    _expect(gate4.valid_until_us == gate4.cert_valid_until_us < gate4.verified_at_us + 300_000_000, "TTL capped by the certificate")
    _raises("upper bound not before certificate.valid_until_utc (M7)", lambda: _verify_g4(w, _gate4(w, s, s.att, tag="g4-m7", at=94.99)))
    for tag, t, boundary in (("cut-res-cert", {"reserved": 94.99, "res_clk": 94.99}, "reservation_boundary"),
                             ("cut-pre-cert", {"pre_clk": 94.99, "effective": 94.99}, "pre_io_boundary")):
        _raises(f"{boundary}: clock upper bound not before live_certification_certificate.valid_until_utc",
                lambda: _verify_cut(w, _cutover(w, s, tag=tag, t=t)))
    for key, value in (("live_certification_certificate_valid_until_utc", CERT_UNTIL),
                       ("gate4_valid_until_utc", compute_gate4_valid_until_utc(_at(80), CERT_UNTIL))):
        _raises(f"cutover_target.{key}", lambda: _verify_cut(w, _cutover(w, s, tag=f"cut-{key[:9]}", target_over={key: value})))


# ------------------------------------------------------------------ cutover negatives


def test_cutover_reusing_attestation_authorization_fails_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    reused = _cutover(world, s15, tag="cut-nonce", nonce=s15.att.nonce)
    _raises("reuses the readiness attestation nonce", lambda: _verify_cut(world, reused))
    same_human = _cutover(world, s15, tag="cut-human", authorizer="readiness_authorizer")
    _raises("authorization.integrity.key_id", lambda: _verify_cut(world, same_human))
    _raises("independent of the readiness_authorizer signer", lambda: _verify_cut(world, same_human, role_key_ids=None, allow_unpinned=True))


def test_cutover_reusing_attestation_authorization_locator_fails_closed(world: SimpleNamespace, s15: SimpleNamespace) -> None:
    """Spec M3/B6: the cutover chain may never name the readiness attestation's authorization receipt."""
    gate4, proof = _verify_g4(world, s15.g4), world.store.get_json_artifact(s15.cut_proof)
    auth, resv = (world.store.get_json_artifact(ArtifactLocator.from_dict(proof[k])) for k in ("authorization_locator", "reservation_locator"))
    ctx = rms.make_s15_check_context(store=world.store, signature_verifier=rbt._Ed25519Verifier(world.keys), require_signed=True,
                                     allow_unpinned=True, required_roles=g4.S15_ALL_ROLE_KEYS)
    reused = {**proof, "authorization_locator": gate4.attestation.authorization_locator.to_dict()}
    _raises("reuses the readiness attestation authorization", lambda: g4._check_authorization(ctx, reused, auth, gate4, resv))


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
    late = _cutover(world, s15, tag="cut-late-effective", t={"executed": 99.995})  # effective 100 s, inside the pre-I/O clock
    _raises("effective_cutover_at_utc: later than execution.executed_at_utc", lambda: _verify_cut(world, late))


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


@pytest.mark.parametrize("field, value", [
    ("consumer_commit_sha", "4" * 40), ("live_flag_key", "ibvi_ads.other_read_v1"),
    ("deployment_config_result_locator", rbt._dummy("smart_ads/deployment_config_execution_result/v1", "other-deployment")),
    ("deployed_release_id", "release:hermes-other"), ("runtime_binary_sha256", "sha256:" + "9" * 64),
])
def test_fresh_readback_three_way_and_slot8_parity(world: SimpleNamespace, s15: SimpleNamespace, field: str, value: Any) -> None:
    """M6/M-2: the fresh readback matches the shadow activation, the tripartite consumer side and the slot-8 deployment."""
    rb = _readback(world, 95, f"rb-{field}", **{field: value})
    fragment = "cutover_target.flag_key" if field == "live_flag_key" else field
    _raises(fragment, lambda: _verify_cut(world, _cutover(world, s15, tag=f"cut-rb-{field}", readback=rb)))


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
