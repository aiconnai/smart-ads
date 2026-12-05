"""Subproject 15 Wave 2B: manifest / validation verifiers over a real Ed25519 world; upstream verifiers owning their suites are stubbed."""
from __future__ import annotations

import ast
from collections.abc import Callable
import copy
import dataclasses
from dataclasses import replace
import functools
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import InMemoryCellObjectStore
from smart_ads.application import readiness_manifest_slots as rms
from smart_ads.application import readiness_manifest_verification as rmv
from smart_ads.application.predecessor_validators import _domain_for_schema
from smart_ads.application.retention_service import ReachabilityClosure
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.consumer import TripartiteCanonicalSide, TripartiteConsumerSide, TripartiteLegacySide, TripartiteTarget
from smart_ads.contracts.consumer import WheelObjectLocator
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord
from smart_ads.contracts.effects import EffectProof, ExecutionReceipt, sort_artifact_locators
from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.pre_cutover_effects import DeploymentConfigExecutionResult, DeploymentTarget
from smart_ads.contracts.pre_cutover_effects import WorkloadIdentityExecutionResult, WorkloadIdentityTarget
from smart_ads.contracts.readiness_manifest import MANIFEST_PREREQUISITE_SLOTS, ManifestValidationRecord, MigrationManifest
from smart_ads.contracts.readiness_manifest import compute_effect_proof_set_digest, compute_resolved_graph_digest
from smart_ads.contracts.scalars import ClosedValidationError
from smart_ads.contracts.schemas import CollectionResult, compute_schema_bundle_digest
from smart_ads.contracts.shadow_proof_set import ShadowAcceptanceRecord
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from tests.unit import _bundle_7b_builders as b7b
from tests.unit import _bundle_7b_world as b7w
from tests.unit import test_pr5_contracts_and_retention_bijection as pr5
from tests.unit import test_rollback_verification as rbt
from tools.governance import p1 as gov_p1

RUN, SHA, TENANT, CELL = rbt.RUN, "sha256:" + "c" * 64, "tenant:ibvi", "cell:c1"
SIGNERS = (*rbt.SIGNERS, *(r for r in rms.S15_MANIFEST_ROLE_KEYS if r not in rbt.SIGNERS), *rms.S15_CERT_7B_ROLE_KEYS)
G2 = rbt._dummy("smart_ads/gate2_approval_receipt/v1", "g2")
ADR = {"repository": "aiconnai/smart-ads", "commit_sha": "a" * 40, "path": "docs/adr/x.md", "git_blob_oid": "b" * 40, "file_content_sha256": SHA}
ACT3 = rbt._dummy("smart_ads/smart_ads_live_read_activation_receipt/v1", "legacy-activation")
OPS = tuple(rbt._dummy(EffectProof.SCHEMA, f"op-read-{i}") for i in range(2))
DAY = functools.partial("2026-11-{}T{}Z".format)
WI_T = tuple(DAY("30", hm) for hm in ("00:00:00", "01:00:00", "00:01:00", "00:02:00", "00:04:00", "00:05:00"))
CAND_T = tuple(DAY("11", hm) for hm in ("04:00:00", "05:00:00", "04:10:00", "04:14:00", "04:14:30", "04:20:00"))
REF_T = tuple(DAY("11", hm) for hm in ("04:00:00", "05:00:00", "04:10:00", "04:16:00", "04:16:30", "04:20:00"))
IDENTITY = ("sha256:" + "1" * 64, "sha256:" + "2" * 64, "sha256:" + "3" * 64)
CERT_UNTIL, _7B_SLOTS = "2026-12-31T00:00:00Z", ("candidate_live_call_7b_effect_proof", "reference_live_call_7b_effect_proof", "certification_7b")
_FILES = (Path(rms.__file__), Path(rmv.__file__), Path(__file__))
ALGOS = {"candidate": b7w.CAND_ALGO, "reference": b7w.REF_ALGO}  # pinned native-to-canonical algorithm digests (MAJOR-1)


def _expect(condition: bool, msg: str = "expectation failed") -> None:
    if not condition: raise AssertionError(msg)

def _raises(fragment: str, fn: Callable[[], Any]) -> None:
    with pytest.raises(ClosedValidationError) as info: fn()
    _expect(fragment in str(info.value), f"{fragment!r} not in {info.value}")


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    directory, out = tmp_path_factory.mktemp("s15_keys"), {}
    for name in SIGNERS:
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(pem := directory / f"{name}.pem")], check=True, capture_output=True)
        out[name] = rbt._Key(pem, raw32 := gov_p1.raw_public_key_from_pem(pem), gov_p1.key_id_for(raw32))
    return out


def _signed(w: SimpleNamespace, doc: dict[str, Any], role: str) -> dict[str, Any]:
    key, body = w.keys[role], {k: v.to_dict() if isinstance(v, ArtifactLocator) else v for k, v in doc.items() if k != "integrity"}
    return gov_p1.sign_envelope({**body, "integrity": P1Integrity(key.key_id, w.reg).to_dict()}, _domain_for_schema(body["$schema"]), key.pem)


def _sign(w: SimpleNamespace, doc: dict[str, Any], role: str) -> ArtifactLocator:
    return w.store.put_json_artifact(doc["$schema"], _signed(w, doc, role))


def _chain(w: SimpleNamespace, spec: tuple[str, str, str], subject: dict[str, Any], preds: list[ArtifactLocator],
           result: ArtifactLocator, t: tuple[str, ...], exec_role: str | None = None) -> ArtifactLocator:
    """Signed authorization -> reservation -> execution -> consumption -> effect proof over ``result``."""
    action, slot, tag = spec
    base, nonce = {"migration_run_context_locator": RUN, "action": action, "dag_slot": slot}, f"nonce-{tag}-0001"
    roles = {"workload_identity_provision": "workload_identity_verifier", "deployment_config_apply": "deployment_verifier"}
    exec_role = exec_role or roles.get(action, "clock")
    auth = _sign(w, {"$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": f"auth:{tag}", "subject": subject,
                     "parameters_digest": SHA, "approving_principal_ref": "principal:ops-01", "issued_at_utc": t[0], "valid_until_utc": t[1],
                     "predecessor_locators": [p.to_dict() for p in sort_artifact_locators(preds, allow_empty=True, field_name="p")],
                     "single_use_nonce": nonce}, "readiness_authorizer")
    link = {"authorization_locator": auth, "single_use_nonce": nonce}
    resv = _sign(w, {"$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "subject": subject, "reservation_id": f"resv:{tag}",
                     "authorization_receipt_digest": auth.content_digest, "reservation_status": "consumed", "in_doubt_reason": None,
                     "reserved_at_utc": t[2]}, "reservation_service")
    exe = _sign(w, {"$schema": ExecutionReceipt.SCHEMA, **base, **link, "subject": subject, "execution_id": f"exec:{tag}",
                    "reservation_locator": resv, "execution_status": "succeeded", "action_result_locator": result, "executed_at_utc": t[3]}, exec_role)
    cons = _sign(w, {"$schema": AuthorizationConsumptionRecord.SCHEMA, **base, **link, "consumption_id": f"cons:{tag}",
                     "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv, "execution_locator": exe,
                     "consumption_status": "consumed", "consumed_at_utc": t[4]}, "consumption_ledger")
    return _sign(w, {"$schema": EffectProof.SCHEMA, **base, "effect_proof_id": f"proof:{tag}", "authorization_locator": auth,
                     "reservation_locator": resv, "execution_locator": exe, "consumption_locator": cons, "action_result_locator": result,
                     "verified_at_utc": t[5]}, "readiness_builder")


def _seed_seam(w: SimpleNamespace) -> None:
    _, release, parity = pr5._build_seam_stack()
    w.release = replace(release, integrity=None)
    w.r_loc = _sign(w, w.release.to_dict(), "clock")
    w.wheel, w.prov = WheelObjectLocator.for_wheel_bytes(b"smart-ads-wheel"), rbt._dummy("smart_ads/wheel_build_provenance/v1", "prov")
    w.parity = _sign(w, replace(parity, legacy_seam_release_locator=w.r_loc, legacy_seam_release_digest=w.r_loc.content_digest,
                                wheel_build_provenance_locator=w.prov, wheel_digest=w.wheel.wheel_digest, integrity=None).to_dict(), "clock")


def _seed_pre_cutover(w: SimpleNamespace, rb: Any) -> None:
    w.wi_res = _sign(w, WorkloadIdentityExecutionResult(RUN, TENANT, CELL, SHA, "principal:wi", "VERIFIED", DAY("30", "00:03:00")).to_dict(),
                     "workload_identity_verifier")
    w.wi_subject = WorkloadIdentityTarget(RUN, TENANT, CELL, SHA, "principal:wi", ACT3).to_dict()
    w.wi = _chain(w, ("workload_identity_provision", "workload_identity_effect_proof", "wi"), w.wi_subject, [ACT3], w.wi_res, WI_T)
    w.dep_res = _sign(w, DeploymentConfigExecutionResult(
        RUN, TENANT, CELL, SHA, "runtime:hermes", CONSUMER_REPOSITORY, "3" * 40, rb.deployed_release_id, rb.runtime_binary_sha256,
        "VERIFIED", DAY("30", "00:03:00")).to_dict(), "deployment_verifier")
    w.dep_subject = DeploymentTarget(RUN, w.wi, TENANT, CELL, SHA, "runtime:hermes").to_dict()
    w.dep = _chain(w, ("deployment_config_apply", "deployment_config_effect_proof", "dep"), w.dep_subject, [w.wi], w.dep_res, WI_T)


def _build_7b(w: SimpleNamespace, record: dict[str, Any] | None = None, results: dict[str, ArtifactLocator] | None = None,
              exec_roles: tuple[str, str] = rms.S15_CERT_7B_ROLE_KEYS[:2], signer: str = "certification_7b_record") -> tuple[ArtifactLocator, ...]:
    """Both PR4 provider-call chains over the stored results plus the rebound, signed 7B record (cand, ref, record)."""
    rec, results = copy.deepcopy(record or w.rec7b), {**w.results, **(results or {})}
    for (side, t), role in zip((("candidate", CAND_T), ("reference", REF_T)), exec_roles):
        ex = rec[f"{side}_execution"]
        subject = {"subject_kind": "provider_call_target", "migration_run_context_locator": RUN.to_dict(), "call_side": side,
                   "admitted_collection_locator": ex["admitted_collection_locator"], "provider_target_ref": ex["provider_target_ref"],
                   "canonical_query_digest": rec["canonical_query_digest"], "tenant_ref": TENANT, "binding_ref": "binding:meta-primary",
                   "registry_snapshot_locator": rec["candidate_execution"]["registry_snapshot_locator"], "account_ref": "account:act-1",
                   "resource_scope_ref": "scope:campaigns-active", "delegation_context_locator": None}
        ex["effect_proof_locator"] = _chain(w, (f"provider_call_7b_{side}", f"{side}_live_call_7b_effect_proof", f"7b-{side}"), subject,
                                            [w.gate3], results[side], t, role).to_dict()
    sides = tuple(ArtifactLocator.from_dict(rec[f"{s}_execution"]["effect_proof_locator"]) for s in ("candidate", "reference"))
    return (*sides, _sign(w, {**rec, "migration_run_context_locator": RUN}, signer))


def _seed_7b(w: SimpleNamespace) -> None:
    """The 7B world re-signed with real Ed25519 keys and bound to RUN; its evidence is stored for the M-3 recomputation."""
    sign = functools.partial(_signed, w, role="clock")
    with pytest.MonkeyPatch.context() as mp:
        for module in (b7w, b7b): mp.setattr(module, "RUN_LOC", RUN)
        mp.setattr(b7w, "sign_p1_dict", sign)
        mp.setattr(b7w, "profile_dict", lambda metric, **kw: sign(b7b.profile_dict(metric, **{**kw, "run": RUN, "signed": False})))
        seven = b7w.build_world(signed_p1=True)
    kw, w.rec7b = seven.kwargs, copy.deepcopy(seven.record)
    for side in ("candidate", "reference"):
        w.rec7b[f"{side}_execution"]["native_request_projection"] = np = _signed(w, w.rec7b[f"{side}_execution"]["native_request_projection"], f"{side}_execution")
        w.rec7b[f"{side}_execution"]["native_request_digest"] = jcs_sha256(np)
    for doc in (*(kw[n].to_dict() for n in ("driver_contract", "candidate_admission", "reference_admission")), *kw["tolerance_profiles"].values()):
        w.store.put_json_artifact(doc["$schema"], doc)  # resolved by the record's locators during the M-3 recomputation
    w.profiles = kw["tolerance_profiles"]
    w.results = {s: w.store.put_json_artifact(CollectionResult.SCHEMA, kw[f"{s}_result"].to_dict()) for s in ("candidate", "reference")}
    w.gate3, w.gate3_state, w.project = kw["gate3_selection"].locator, kw["gate3_selection"], kw["project_native_request"]
    w.cand, w.ref, w.cert7b = _build_7b(w)
    w.fp = Gate3CertificationFingerprintContract.from_dict(w.rec7b["candidate_execution"]["gate3_certification_fingerprint"]).digest()


def _head(w: SimpleNamespace, **over: Any) -> ArtifactLocator:
    return _sign(w, {"$schema": "smart_ads/live_certification_head/v1", "migration_run_context_locator": RUN, "head_epoch": 1,
                     "transition_locator": w.transition, "certificate_locator": w.certificate, "certified_fingerprint_digest": w.fp,
                     "previous_head_locator": None, "published_at_utc": DAY("29", "00:02:00"), **over}, "certification_head_service")


def _seed_live_cert(w: SimpleNamespace) -> None:
    base, auth = {"migration_run_context_locator": RUN, "certified_fingerprint_digest": w.fp}, "certification_transition_authority"
    w.transition = _sign(w, {"$schema": "smart_ads/live_certification_transition/v1", **base, "transition_kind": "initial",
                             "certification_7b_locator": w.cert7b, "gate3_selection_locator": w.gate3, "candidate_effect_proof_locator": w.cand,
                             "reference_effect_proof_locator": w.ref, "previous_head_locator": None, "finalized_at_utc": DAY("29", "00:00:00")}, auth)
    w.certificate = _sign(w, {"$schema": "smart_ads/live_certification_certificate/v1", **base, "transition_locator": w.transition,
                              "issued_at_utc": DAY("29", "00:01:00"), "valid_until_utc": w.cert_until}, auth)
    w.head = _head(w)


def _resolved(w: SimpleNamespace, **over: Any) -> ResolvedLiveCertificationState:
    """M-1: the re-resolved live certification matching the head chain and the certified 7B query / driver / fingerprint."""
    rec, fp = w.rec7b, w.rec7b["candidate_execution"]["gate3_certification_fingerprint"]
    query, cand = rec["canonical_query_contract"], rec["candidate_execution"]
    return ResolvedLiveCertificationState(**{
        "head_locator": w.head, "transition_locator": w.transition, "certificate_locator": w.certificate, "tenant_ref": query["tenant_ref"],
        "binding_ref": query["binding_ref"], "resource_scope_ref": query["resource_scope_ref"], "driver_id": cand["driver_id"],
        "driver_contract_digest": cand["driver_contract_digest"], "canonical_query_digest": rec["canonical_query_digest"],
        "schema_bundle_digest": fp["schema_bundle_digest"], "resource_mapping_contract_digest": fp["resource_mapping_contract_digest"],
        "certificate_issued_at_utc": DAY("29", "00:01:00"), "certificate_valid_until_utc": w.cert_until, "certified_fingerprint_digest": w.fp,
        "renewal_selection_role": "certification", "renewal_fingerprint_digest": w.fp, **over})


def _decision(w: SimpleNamespace, mode: str = "manual") -> ArtifactLocator:
    return _sign(w, {"$schema": "smart_ads/delivery_mode_decision_receipt/v1", "gate2_receipt_locator": G2, "approved_adr_git_identity": ADR,
                     "run_context_locator": RUN, "delivery_mode": mode, "decided_by_principal_ref": "principal:owner",
                     "decided_at_utc": DAY("01", "00:00:00")}, "delivery_decision_owner")


def _tripartite(w: SimpleNamespace, ff: Any) -> TripartiteTarget:
    rel = w.release
    legacy = TripartiteLegacySide("mbras-tech/mbras-campaigns", rel.protected_release_identity.commit_sha, w.r_loc, rel.seam_git_artifact,
                                  rel.seam_contract_locator, rel.seam_contract_digest)
    canonical = TripartiteCanonicalSide("aiconnai/smart-ads", "b" * 40, w.wheel, w.wheel.wheel_digest, w.prov)
    consumer = TripartiteConsumerSide(ff.consumer_repository, ff.consumer_commit_sha, ff.adapter_git_artifact, ff.feature_flag_git_artifact,
                                      w.rw.locs["flag"], w.rw.locs["delegation"], SHA)
    return TripartiteTarget(legacy, canonical, consumer)


def _manifest(w: SimpleNamespace, slots: dict[str, ArtifactLocator] | None = None, **over: Any) -> ArtifactLocator:
    merged = {**w.slots, **(slots or {})}
    return _sign(w, {"$schema": MigrationManifest.SCHEMA, "migration_run_context_locator": RUN, "generated_at_utc": rbt._iso(rbt.T0 + 65_000),
                     "live_certification_head_locator": w.head, "tripartite_target": w.tripartite.to_dict(),
                     "prerequisite_locators": [{"slot": n, "locator": merged[n].to_dict()} for n, _ in MANIFEST_PREREQUISITE_SLOTS], **over},
                 "readiness_builder")


def _slots(w: SimpleNamespace) -> dict[str, ArtifactLocator]:
    acc = ShadowAcceptanceRecord.from_dict(w.store.get_json_artifact(w.rw.locs["acceptance"]), require_signed=True)
    return {"decomposition_manifest": w.release.decomposition_manifest_locator, "delivery_mode_decision": _decision(w),
            "legacy_live_read_activation": ACT3, "gov1_convergence": rbt._dummy("smart_ads/gov1_convergence_record/v1", "gov1"),
            "certification_7a": rbt._dummy("smart_ads/certification_7a_record/v1", "7a"), "gate3_selection": w.gate3,
            "workload_identity_effect_proof": w.wi, "deployment_config_effect_proof": w.dep, "candidate_live_call_7b_effect_proof": w.cand,
            "reference_live_call_7b_effect_proof": w.ref, "certification_7b": w.cert7b, "live_certification_transition": w.transition,
            "live_certification_certificate": w.certificate, "seam_parity": w.parity, "shadow_mode_effect_proof": acc.shadow_mode_effect_proof_locator,
            "shadow_acceptance": w.rw.locs["acceptance"], "operational_read_proof_set": acc.operational_read_proof_set_locator,
            "rollback_test_effect_proof": w.rw.locs["proof"], "rollback_test_receipt": w.rw.locs["receipt"]}


def _make_world(keys: dict[str, Any], base: SimpleNamespace | None = None, cert_until: str = CERT_UNTIL) -> SimpleNamespace:
    """The signed 19-slot world; ``base`` shares its store and pre-certification evidence, re-signing only the live chain."""
    if base is None:
        w = SimpleNamespace(keys=keys, store=InMemoryCellObjectStore())
        w.reg = w.store.put_json_artifact(rbt.REG_SCHEMA, {"$schema": rbt.REG_SCHEMA, "keys": sorted(k.key_id for k in keys.values())})
        _, _, w.ff, rb = pr5._build_consumer_stack()
        for seed in (_seed_seam, functools.partial(_seed_pre_cutover, rb=rb), _seed_7b):
            seed(w)
    else:
        w = SimpleNamespace(**{k: v for k, v in vars(base).items() if not k.startswith("s15")})
    w.cert_until = cert_until
    _seed_live_cert(w)
    w.rw = rbt._build(keys, store=w.store, over={"readback": {"deployment_config_result_locator": w.dep_res.to_dict()},
        "activation": {"legacy_seam_release_locator": w.r_loc.to_dict(), "seam_parity_record_locator": w.parity.to_dict()},
        "acceptance": {"live_certification_head_locator": w.head.to_dict(), "certified_fingerprint_digest": w.fp}})
    w.tripartite, w.slots = _tripartite(w, w.ff), _slots(w)
    w.manifest = _manifest(w)
    w.roles, w.cert7b_roles = ({r: keys[r].key_id for r in roles} for roles in (rms.S15_MANIFEST_ROLE_KEYS, rms.S15_CERT_7B_ROLE_KEYS))
    w.effect_roles = {"authorization": keys["authorizer"].key_id, "reservation": keys["reservation_service"].key_id,
                      "execution": keys["toggle_executor"].key_id, "consumption": keys["consumption_ledger"].key_id,
                      "effect_proof": keys["readiness_builder"].key_id}
    w.resolved = _resolved(w)
    return w


@pytest.fixture(scope="module")
def world(keys: dict[str, Any]) -> SimpleNamespace:
    return _make_world(keys)


def _closure(w: SimpleNamespace, roots: tuple[ArtifactLocator, ...], **_: Any) -> ReachabilityClosure:
    stored = (*roots, *(w.slots[n] for n in ("delivery_mode_decision", "workload_identity_effect_proof", "deployment_config_effect_proof",
                                             "certification_7b", "live_certification_transition", "seam_parity", "rollback_test_receipt")), w.head)
    arts = tuple(sorted({canonicalize_jcs(loc.to_dict()): loc for loc in stored}.items()))
    return ReachabilityClosure(tuple(roots), tuple(sorted({loc.object_ref for _, loc in arts})), tuple(loc for _, loc in arts), SHA)


@pytest.fixture
def stubs(world: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    cfg = SimpleNamespace(gate3_calls=[], tripartite_calls=[], revalidated="2026-11-11T04:05:00Z", valid_until="2026-11-11T04:20:00Z")

    def gate3(**kw: Any) -> SimpleNamespace:
        cfg.gate3_calls.append(kw)
        return SimpleNamespace(resolved_state=replace(world.gate3_state, locator=kw["selection_locator"], certification_fingerprint_digest=world.fp,
                                                      revalidated_at_utc=cfg.revalidated, valid_until_utc=cfg.valid_until))

    def shadow(**kw: Any) -> SimpleNamespace:
        rec = ShadowAcceptanceRecord.from_dict(world.store.get_json_artifact(kw["record_locator"]), require_signed=True)
        proof_set = SimpleNamespace(proof_set_locator=rec.operational_read_proof_set_locator, operational_read_effect_proof_locators=OPS)
        return SimpleNamespace(record=rec, record_locator=kw["record_locator"], proof_set=proof_set)

    for module, name, fn in (
        (rmv, "verify_stored_migration_run_context", lambda *a, **k: {"gate2_receipt_locator": G2.to_dict(), "approved_adr_git_identity": ADR}),
        (rmv, "verify_live_read_activation_receipt", lambda **k: SimpleNamespace(activation=SimpleNamespace(issued_at_utc=DAY("20", "00:00:00")))),
        (rmv, "verify_tripartite_target", lambda target, **k: cfg.tripartite_calls.append(k) or target),
        (rmv, "verify_stored_decomposition_tip", lambda *a, **k: ({}, {})), (rms, "verify_gate3_selection_chain", gate3),
        (rmv, "verify_shadow_acceptance_record", shadow), (rmv, "_compute_reachability", functools.partial(_closure, world))):
        monkeypatch.setattr(module, name, fn)
    return cfg


def _replay(w: SimpleNamespace, **over: Any) -> rmv.ManifestReplayInputs:
    return rmv.ManifestReplayInputs(rbt._dummy("smart_ads/decomposition_manifest_head/v1", "3"), rbt._dummy("smart_ads/wheel_boundary_report/v1", "wb"),
                                    b"seam", b"conductor", object(), **{"cert_7b_project_native_request": w.project, **over})


def _pins(w: SimpleNamespace, **over: Any) -> dict[str, Any]:
    return {"store": w.store, "replay": _replay(w), "role_key_ids": w.roles, "rollback_role_key_ids": w.rw.roles,
            "shadow_operator_key_ids": {"operator": w.keys["policy_owner"].key_id}, "shadow_effect_key_ids": w.effect_roles,
            "signature_verifier": rbt._Ed25519Verifier(w.keys), "expected_clock_key_id": w.keys["clock"].key_id,
            "cert_7b_role_key_ids": w.cert7b_roles, "resolved_live_certification": w.resolved, **over}


def _verify_manifest(w: SimpleNamespace, manifest: ArtifactLocator | None = None, **over: Any) -> rmv.VerifiedMigrationManifest:
    return rmv.verify_migration_manifest(manifest_locator=manifest or w.manifest, clock=w.rw.clock, **_pins(w, **over))


def _record(w: SimpleNamespace, vm: rmv.VerifiedMigrationManifest, **over: Any) -> ArtifactLocator:
    head = vm.live_cert.head_locator
    return _sign(w, {"$schema": ManifestValidationRecord.SCHEMA, "migration_run_context_locator": RUN, "manifest_locator": vm.manifest_locator,
        "manifest_digest": vm.manifest_identity_digest, "observed_live_certification_head_locator": head,
        "observed_live_certification_head_epoch": vm.live_cert.head_epoch, "observed_live_certification_head_digest": head.content_digest,
        "validator_binary_digest": IDENTITY[0], "validator_build_digest": IDENTITY[1], "validator_source_digest": IDENTITY[2],
        "schema_bundle_digest": compute_schema_bundle_digest(), "profile_inventory_digest": rmv.compute_profile_inventory_digest(),
        "clock_attestation_locator": w.rw.locs["clock:outer"], "validated_at_utc": rbt._iso(rbt.T0 + 70_000),
        "resolved_locator_set": [loc.to_dict() for loc in vm.resolved_locator_set], "resolved_graph_digest": vm.resolved_graph_digest,
        "tripartite_equality_digest": vm.tripartite_equality_digest, "effect_proof_set_digest": vm.effect_proof_set_digest,
        "rollback_receipt_digest": vm.rollback_receipt_digest, "validation_status": "PASS", **over}, "readiness_validator")


def _validate(w: SimpleNamespace, record: ArtifactLocator, **over: Any) -> rmv.VerifiedManifestValidation:
    identity = rmv.ExpectedValidatorIdentity(*IDENTITY, rmv.compute_profile_inventory_digest())
    return rmv.verify_manifest_validation_record(validation_record_locator=record, **_pins(w, expected_validator_identity=identity, **over))


def test_manifest_and_validation_record_verify_end_to_end(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    vm = _verify_manifest(world)
    manifest = MigrationManifest.from_dict(world.store.get_json_artifact(world.manifest), require_signed=True)
    _expect(manifest.integrity is not None and vm.manifest_identity_digest == manifest.integrity.content_digest, "B3 identity")
    _expect(vm.manifest_identity_digest != world.manifest.content_digest, "identity is not the locator digest")
    _expect(vm.live_cert.head_epoch == 1 and vm.live_cert.certified_fingerprint_digest == world.fp, "B1 head bundle")
    effects = [*(world.slots[n] for n in rmv._MANIFEST_EFFECT_SLOTS), *OPS]
    _expect(vm.effect_proof_set_digest == compute_effect_proof_set_digest(effects), "M3 effect-proof set digest")
    _expect(vm.rollback_receipt_digest == world.slots["rollback_test_receipt"].content_digest, "M3 rollback digest")
    _expect(vm.resolved_graph_digest == compute_resolved_graph_digest(vm.resolved_locator_set), "M3 graph digest")
    _expect(vm.tripartite_equality_digest == world.tripartite.tripartite_digest, "M3 tripartite digest")
    _expect(vm.rollback_receipt.receipt_locator == world.slots["rollback_test_receipt"], "real S14 receipt verified")
    dep = DeploymentConfigExecutionResult.from_dict(world.store.get_json_artifact(world.dep_res), require_signed=True)
    _expect((vm.deployment_config_result_locator, vm.deployed_release_id, vm.runtime_binary_sha256)
            == (world.dep_res, dep.deployed_release_id, dep.runtime_binary_sha256), "M-2 slot-8 deployment identity carried")
    validated = _validate(world, _record(world, vm))
    _expect(validated.manifest.manifest_locator == world.manifest and validated.record.validation_status == "PASS", "validation PASS")
    _expect(validated.validated_at_us <= validated.clock_upper_us, "validated_at inside the authenticated clock")


def test_gate3_freshness_is_historical_not_validation_time(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    """M5: the selection expired long before validation, yet it was fresh at both 7B executions."""
    _validate(world, _record(world, _verify_manifest(world)))
    _expect(all(c["pre_dispatch_check"] is False and "clock" not in c for c in stubs.gate3_calls), "no current-clock Gate-3 check")
    stubs.revalidated, stubs.valid_until = "2026-11-11T04:00:00Z", "2026-11-11T04:15:00Z"  # exact 900 s; reference executed at 04:16
    _raises("not fresh at the recorded reference", lambda: _verify_manifest(world))


def test_reordered_slot_and_wrong_manifest_signer_fail_closed(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    doc = {k: v for k, v in world.store.get_json_artifact(world.manifest).items() if k != "integrity"}
    slots = [*doc["prerequisite_locators"][1::-1], *doc["prerequisite_locators"][2:]]  # first two slots swapped
    _raises("canonical order", lambda: _verify_manifest(world, _sign(world, {**doc, "prerequisite_locators": slots}, "readiness_builder")))
    _raises("role_key_ids['readiness_builder']", lambda: _verify_manifest(world, _sign(world, doc, "readiness_validator")))


def test_stale_or_forked_live_certification_head_fails_closed(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    forked = _manifest(world, live_certification_head_locator=_head(world, head_epoch=2).to_dict())
    _raises("forked or stale lineage", lambda: _verify_manifest(world, forked))
    stale = _manifest(world, live_certification_head_locator=_head(world, transition_locator=world.cert7b.to_dict()).to_dict())
    _raises("live_certification_head.transition_locator", lambda: _verify_manifest(world, stale))
    other_fp = _manifest(world, live_certification_head_locator=_head(world, certified_fingerprint_digest=SHA).to_dict())
    _raises("certified_fingerprint_digest", lambda: _verify_manifest(world, other_fp))


def test_non_manual_delivery_mode_fails_closed(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    manifest = _manifest(world, {"delivery_mode_decision": _decision(world, "autonomous")})
    _raises("delivery_mode_decision.delivery_mode", lambda: _verify_manifest(world, manifest))


def test_pre_cutover_effects_require_exact_predecessors(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    """M2: same-typed but different predecessors are rejected for slot 7 and slot 8."""
    other_act = rbt._dummy(ACT3.artifact_type, "other-activation")
    wi = _chain(world, ("workload_identity_provision", "workload_identity_effect_proof", "wi-bad"), world.wi_subject, [other_act], world.wi_res, WI_T)
    _raises("missing exact smart_ads/smart_ads_live_read_activation_receipt/v1",
            lambda: _verify_manifest(world, _manifest(world, {"workload_identity_effect_proof": wi})))
    dep = _chain(world, ("deployment_config_apply", "deployment_config_effect_proof", "dep-bad"), world.dep_subject,
                 [rbt._dummy(EffectProof.SCHEMA, "other-wi")], world.dep_res, WI_T)
    _raises("missing exact smart_ads/effect_proof/v1", lambda: _verify_manifest(world, _manifest(world, {"deployment_config_effect_proof": dep})))


def test_7b_slot_reuse_across_candidate_and_reference_fails_closed(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    manifest = _manifest(world, {"reference_live_call_7b_effect_proof": world.cand})
    _raises("candidate and reference must be distinct", lambda: _verify_manifest(world, manifest))


def test_manifest_generated_before_a_prerequisite_fails_closed(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    early = _manifest(world, generated_at_utc=rbt._iso(rbt.T0 + 30_000))
    _raises("precedes prerequisite rollback_test_receipt.completed_at_utc (M9)", lambda: _verify_manifest(world, early))


def test_manifest_digest_must_be_integrity_digest_not_locator_digest(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    vm = _verify_manifest(world)
    _raises("manifest_digest", lambda: _validate(world, _record(world, vm, manifest_digest=world.manifest.content_digest)))


def test_validator_identity_and_profile_pins(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    vm = _verify_manifest(world)
    _raises("schema_bundle_digest", lambda: _validate(world, _record(world, vm, schema_bundle_digest=SHA)))
    _raises("profile_inventory_digest", lambda: _validate(world, _record(world, vm, profile_inventory_digest=SHA)))
    _raises("validator_build_digest", lambda: _validate(world, _record(world, vm, validator_build_digest=SHA)))
    _raises("expected_validator_identity: required", lambda: rmv.verify_manifest_validation_record(validation_record_locator=_record(world, vm), **_pins(world)))
    s15_schema, s15_prof = min((a, b) for a, b in rmv.allowed_inventory_digest_pairs() if a != compute_schema_bundle_digest())
    _expect(rmv.verify_manifest_validation_record(
        validation_record_locator=_record(world, vm, schema_bundle_digest=s15_schema, profile_inventory_digest=s15_prof),
        **_pins(world, expected_validator_identity=rmv.ExpectedValidatorIdentity(*IDENTITY, s15_prof)),
    ).record.profile_inventory_digest == s15_prof, "historical S15 mvr accepted")
    _raises("pair mismatch", lambda: _validate(world, _record(world, vm, schema_bundle_digest=s15_schema)))


def test_tampered_derived_digests_fail_closed(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    vm = _verify_manifest(world)
    cut = vm.resolved_locator_set[1:]
    for over, fragment in (
        ({"resolved_locator_set": [x.to_dict() for x in cut], "resolved_graph_digest": compute_resolved_graph_digest(cut)}, "resolved_locator_set"),
        ({"effect_proof_set_digest": jcs_sha256(["tampered"])}, "effect_proof_set_digest"),
        ({"rollback_receipt_digest": world.slots["rollback_test_effect_proof"].content_digest}, "rollback_receipt_digest"),
        ({"observed_live_certification_head_epoch": 2}, "observed_live_certification_head_epoch")):
        _raises(fragment, functools.partial(_validate, world, _record(world, vm, **over)))


def test_validated_before_manifest_generated_fails_closed(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    vm = _verify_manifest(world, _manifest(world, generated_at_utc=rbt._iso(rbt.T0 + 75_000)))
    _raises("validated_at_utc: precedes migration_manifest.generated_at_utc (M9)", lambda: _validate(world, _record(world, vm)))


def test_outer_clock_bounds_validated_at(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    record = _record(world, _verify_manifest(world))
    early = ClockAttestation.from_dict(world.store.get_json_artifact(world.rw.locs["clock:previous"]), require_signed=True)
    _raises("later than the caller clock upper bound", lambda: _validate(world, record, clock=early))


def test_resolved_live_certification_is_required_and_bound(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    record = _record(world, _verify_manifest(world))
    for call in (functools.partial(_verify_manifest, world), functools.partial(_validate, world, record)):
        _raises("resolved_live_certification: required when require_signed=True", functools.partial(call, resolved_live_certification=None))
    _verify_manifest(world, resolved_live_certification=None, allow_unpinned=True)
    _raises("resolved_live_certification.driver_id", lambda: _verify_manifest(world, resolved_live_certification=_resolved(world, driver_id="other")))
    drifted = _resolved(world, head_locator=_head(world, published_at_utc=DAY("29", "00:03:00")))
    _raises("resolved_state.head_locator", lambda: _verify_manifest(world, resolved_live_certification=drifted))


def test_7b_record_is_recomputed_from_stored_evidence(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    def verify_7b(triple: tuple[ArtifactLocator, ...], **over: Any) -> Any:
        return _verify_manifest(world, _manifest(world, dict(zip(_7B_SLOTS, triple))), **over)

    _raises("asserted_comparison_mismatch", lambda: verify_7b(_build_7b(world, _tampered_reconciliation(world))))
    ex = {k: ArtifactLocator.from_dict(v) for k, v in world.rec7b["candidate_execution"].items() if k.endswith(("collection_locator", "snapshot_locator"))}
    other = b7b.collection_result(b7b.facts_for(b7b.CANDIDATE_VALUES), side="candidate", retrieved_at="2026-11-11T04:15:01.000000Z",
                                  admitted_locator=ex["admitted_collection_locator"], registry_locator=ex["registry_snapshot_locator"])
    _raises("collection_result_mismatch", lambda: verify_7b(_build_7b(world, results={"candidate": _sign(world, other.to_dict(), "clock")})))
    _raises("candidate_live_call_7b_effect_proof.execution.integrity.key_id: does not match cert_7b_role_key_ids['candidate_execution']",
            lambda: verify_7b(_build_7b(world, exec_roles=("clock", "reference_execution"))))
    _raises("certification_7b_record.integrity.key_id: does not match cert_7b_role_key_ids['certification_7b_record']",
            lambda: verify_7b(_build_7b(world, signer="clock")))
    _verify_manifest(world, replay=_replay(world, cert_7b_tolerance_profiles=world.profiles))
    resigned = {**world.profiles, b7b.CLICKS: _signed(world, world.profiles[b7b.CLICKS], "readiness_builder")}
    _raises("tolerance_profile_locator_mismatch", lambda: _verify_manifest(world, replay=_replay(world, cert_7b_tolerance_profiles=resigned)))
    swapped = {**world.roles, "readiness_authorizer": world.roles["readiness_attestor"], "readiness_attestor": world.roles["readiness_authorizer"]}
    _raises("candidate_live_call_7b_effect_proof.authorization.integrity.key_id", lambda: _verify_manifest(world, role_key_ids=swapped))


def _tampered_reconciliation(w: SimpleNamespace) -> dict[str, Any]:
    recs = copy.deepcopy(w.rec7b["fact_reconciliations"])
    return b7w.reseal(dict(w.rec7b, fact_reconciliations=[*recs[:4], {**recs[4], **b7b.EXACT_ROW}, *recs[5:]]))


def _packaged(w: SimpleNamespace, **over: Any) -> rmv.ManifestReplayInputs:
    return _replay(w, cert_7b_project_native_request=None, **over)  # no injected projector: the packaged, digest-pinned one


def _native_tampered(w: SimpleNamespace, **over: Any) -> ArtifactLocator:
    rec = copy.deepcopy(w.rec7b)  # the reference native request re-signed and digest-resealed with ``over``
    native = _signed(w, {**rec["reference_execution"]["native_request_projection"], **over}, "reference_execution")
    rec["reference_execution"].update(native_request_projection=native, native_request_digest=jcs_sha256(native))
    return _manifest(w, dict(zip(_7B_SLOTS, _build_7b(w, rec))))


def test_packaged_projector_recomputes_7b_from_pinned_algorithm_digests(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    """MAJOR-1: CLI / wheel verifiers pin only the algorithm digests; the packaged projector never reads the record's query."""
    _verify_manifest(world, replay=_packaged(world, cert_7b_algorithm_digests=ALGOS))
    for digests, fragment in (({**ALGOS, "reference": SHA}, "projection_algorithm_digest[reference]"), ({**ALGOS, "candidate": SHA}, "[candidate]"),
                              ({"candidate": SHA}, "digests: expected exactly"), ({**ALGOS, "reference": "sha256:x"}, "digests['reference']")):
        _raises(fragment, functools.partial(_verify_manifest, world, replay=_packaged(world, cert_7b_algorithm_digests=digests)))
    _raises("replay.cert_7b_project_native_request / cert_7b_algorithm_digests: required", lambda: _verify_manifest(world, replay=_packaged(world)))
    for over in ({"metrics": ["clicks", "impressions"]}, {"metrics": ["clicks", "impressions", "reach"]}, {"currency": "USD"}, {"pagination": "first_page_only"}):
        _raises("native_projection_mismatch", lambda: _verify_manifest(world, _native_tampered(world, **over), replay=_packaged(world, cert_7b_algorithm_digests=ALGOS)))


def test_allow_unpinned_still_recomputes_7b(world: SimpleNamespace, stubs: SimpleNamespace) -> None:
    _verify_manifest(world, replay=_packaged(world), allow_unpinned=True)  # Spec MINOR-1: unpinned never skips the 7B recomputation
    manifest = _manifest(world, dict(zip(_7B_SLOTS, _build_7b(world, _tampered_reconciliation(world)))))
    for replay in (_packaged(world), _replay(world)):
        _raises("asserted_comparison_mismatch", functools.partial(_verify_manifest, world, manifest, replay=replay, allow_unpinned=True))


def _view(obj: Any, **over: Any) -> SimpleNamespace:
    return SimpleNamespace(**{**{f.name: getattr(obj, f.name) for f in dataclasses.fields(obj)}, **over})


@pytest.mark.parametrize("member", ["authorization_locator", "reservation_locator", "execution_locator", "consumption_locator",
                                    "action_result_locator", "provider_target_ref", "single_use_nonce", "canonical_query_digest"])
def test_7b_pair_shares_no_record_nonce_target_or_result(world: SimpleNamespace, member: str) -> None:
    """Spec M4: candidate and reference share only the query and the run."""
    ctx = rms.make_s15_check_context(store=world.store, signature_verifier=rbt._Ed25519Verifier(world.keys), require_signed=True, allow_unpinned=True)
    cand, ref = (rms._load_pr4_side(ctx, loc, side) for loc, side in zip((world.cand, world.ref), rms._7B_SIDES))
    proof, auth = ref[0], ref[1]
    if member.endswith("_locator"):
        proof = _view(proof, **{member: getattr(cand[0], member)})
    elif member == "single_use_nonce":
        auth = _view(auth, single_use_nonce=cand[1].single_use_nonce)
    else:
        auth = _view(auth, subject=_view(auth.subject, **{member: SHA if "digest" in member else cand[1].subject.provider_target_ref}))
    _raises("certification_7b_pair.canonical_query_digest" if "digest" in member else f"{member}: candidate and reference must be distinct",
            lambda: rms._check_7b_distinct(cand, (proof, auth, *ref[2:])))


def test_role_map_duplicates_missing_and_shared_service_mismatch(world: SimpleNamespace) -> None:
    kw = {"rollback_role_key_ids": world.rw.roles, "require_signed": True, "allow_unpinned": False, "cert_7b_role_key_ids": world.cert7b_roles,
          "shadow_operator_key_ids": {"operator": world.keys["policy_owner"].key_id}, "shadow_effect_key_ids": world.effect_roles}
    _expect(rms.check_s15_role_map(world.roles, **kw).cert_7b == world.cert7b_roles, "exact 7B pins kept")
    _raises("pairwise distinct", lambda: rms.check_s15_role_map({**world.roles, "readiness_attestor": world.roles["readiness_validator"]}, **kw))
    _raises("must pin exactly", lambda: rms.check_s15_role_map({k: v for k, v in world.roles.items() if k != "readiness_attestor"}, **kw))
    _raises("shared service", lambda: rms.check_s15_role_map(world.roles, **{**kw, "rollback_role_key_ids": {**world.rw.roles, "reservation_service": world.keys["clock"].key_id}}))
    _raises("shared service", lambda: rms.check_s15_role_map(world.roles, **{**kw, "shadow_effect_key_ids": {**world.effect_roles, "consumption": world.keys["clock"].key_id}}))
    _raises("required when require_signed=True", lambda: rms.check_s15_role_map(None, **kw))
    _raises("required when require_signed=True", lambda: rms.check_s15_role_map(world.roles, **{**kw, "cert_7b_role_key_ids": None}))
    _raises("must be distinct keys", lambda: rms.check_s15_role_map(world.roles, **{**kw, "cert_7b_role_key_ids": {**world.cert7b_roles, "reference_execution": world.cert7b_roles["candidate_execution"]}}))
    _raises("must pin exactly", lambda: rms.check_s15_role_map(world.roles, **{**kw, "cert_7b_role_key_ids": world.roles}))


def test_module_budgets_no_asserts_and_sorted_exports() -> None:
    for path in _FILES:
        tree = ast.parse(source := path.read_text(encoding="utf-8"))
        _expect(len(source.splitlines()) <= 550, f"{path.name}: more than 550 lines")
        _expect(not any(isinstance(node, ast.Assert) for node in ast.walk(tree)), f"{path.name}: contains assert")
        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        _expect(all(n.end_lineno is not None and n.end_lineno - n.lineno + 1 <= 49 for n in functions), f"{path.name}: function > 49 lines")
    for module in (rms, rmv):
        _expect(list(module.__all__) == sorted(set(module.__all__)), f"{module.__name__}: __all__ must be sorted and unique")
        _expect(all(hasattr(module, name) for name in module.__all__), f"{module.__name__}: dangling export")
