"""Stub-free signed upstream evidence for the Subprojeto 15 Gate-4 CLI `PASS` world (S11–S13, 7B and live certification).

One anchor-signed root `key_authorization_registry/v1` (no snapshot locator) authorises every role key for every P1 schema;
`Env.sign` signs each envelope with its ADR §12.7 role key and stores it in ONE `FilesystemCellObjectStore`. Nothing here is a
placeholder locator: every reference the manifest closure reaches resolves to a real, signed, time-stamped envelope.
"""
from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
import copy
from dataclasses import dataclass, field, replace
import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.analytics.certification import AttestedCertificationInput
from smart_ads.analytics.formulas import CertificationInput, DerivedCertificationStatus
from smart_ads.analytics.reporting import CanonicalReportInput, ReportExecution, render_canonical_report_result
from smart_ads.application.gate4_cutover_verification import S15_ALL_ROLE_KEYS
from smart_ads.application.readiness_manifest_slots import S15_CERT_7B_ROLE_KEYS
from smart_ads.application.rollback_drill_checks import ROLLBACK_ROLE_KEYS
from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY, SmartAdsLiveReadActivationReceipt
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, IbviAdsDelegationContext
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord
from smart_ads.contracts.effects import EffectProof, ExecutionReceipt, sort_artifact_locators
from smart_ads.contracts.gate3 import Gate3CertificationFingerprintContract, Gate3EvidencePacket, Gate3FreshnessProfile
from smart_ads.contracts.gate3 import Gate3ReferenceClientIdentity, Gate3SelectionReceipt, official_source_locators_digest
from smart_ads.contracts.gate3 import supported_versions_observed_digest
from smart_ads.contracts.jcs import ArtifactLocator, P1Integrity, jcs_sha256
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity, OperationalReadEvidence
from smart_ads.contracts.pre_cutover_effects import DeploymentConfigExecutionResult, DeploymentTarget
from smart_ads.contracts.pre_cutover_effects import WorkloadIdentityExecutionResult, WorkloadIdentityTarget
from smart_ads.contracts.schemas import PurposePrerequisiteLocators
from smart_ads.contracts.seam import SeamParityRecord
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken
from smart_ads.contracts.shadow_proof_set import ShadowModeActivationResult
from smart_ads.domain.catalog import ActivePartitionHead, DatasetSnapshot, GenerationManifest
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract import _s12_prereqs as s12
from tests.governance import _pr45_pr4_fixtures as pr4, _pr45_pr5_fixtures as pr5w, _pr45_pr5_seam_fixtures as seam, _s13_cli_fixtures as s13
from tests.governance._pr45_fixtures import _resolve_p1_prefix, make_ed25519_keypair, sign_and_store_envelope
from tests.governance._s14_cli_fixtures import Key, put_registry
from tests.unit import _bundle_7b_builders as b7b, _bundle_7b_world as b7w, test_certification_7a_record as t7a
from tests.unit import test_pr5_contracts_and_retention_bijection as pr5
from tools.governance import artifacts as gov_artifacts, decomposition_scope as gov_scope, p1

TENANT, CELL, BINDING, SCOPE = "tenant:ibvi", "cell:ibvi-primary", "binding:meta-primary", "scope:campaigns-active"
SHA = "sha256:" + "c" * 64
CERT_UNTIL, OPERATOR = "2026-12-31T00:00:00Z", "principal:ops-01"
SHARED_ROLLBACK = frozenset({"reservation_service", "consumption_ledger", "readiness_builder"})
ROLE_NAMES = (
    *S15_ALL_ROLE_KEYS, *S15_CERT_7B_ROLE_KEYS, *(f"rb_{r}" for r in ROLLBACK_ROLE_KEYS if r not in SHARED_ROLLBACK),
    "shadow_operator", "shadow_authorizer", "shadow_executor", "clock", "upstream",
)
ALGOS = {"candidate": b7w.CAND_ALGO, "reference": b7w.REF_ALGO}
_DAY = "2026-{}T{}Z".format
WI_T = tuple(_DAY("10-31", hm) for hm in ("00:00:00", "23:00:00", "00:01:00", "00:02:00", "00:04:00", "00:05:00"))
DEP_T = tuple(_DAY("11-01", hm) for hm in ("00:00:00", "23:00:00", "00:01:00", "00:02:00", "00:04:00", "00:05:00"))
CAND_T = tuple(_DAY("11-11", hm) for hm in ("04:00:00", "05:00:00", "04:10:00", "04:14:00", "04:14:30", "04:20:00"))
REF_T = tuple(_DAY("11-11", hm) for hm in ("04:00:00", "05:00:00", "04:10:00", "04:16:00", "04:16:30", "04:20:00"))
GATE3_WINDOW = ("2026-11-11T04:05:00Z", "2026-11-11T04:20:00Z")
_MONDAY = datetime.date(2026, 11, 2)
SHADOW_EFFECT = {"authorization": "shadow_authorizer", "reservation": "reservation_service", "execution": "shadow_executor",
                 "consumption": "consumption_ledger", "effect_proof": "readiness_builder"}


def plain(doc: Any) -> dict[str, Any]:
    """Model or mapping -> JSON body without `integrity` (top-level locators serialised)."""
    raw = doc.to_dict() if hasattr(doc, "to_dict") else dict(doc)
    return {k: v.to_dict() if isinstance(v, ArtifactLocator) else v for k, v in raw.items() if k != "integrity"}


@dataclass
class Env:
    """One store, one anchor-signed registry, one Ed25519 key per role; `sign` signs + stores any P1 body."""
    root: Path
    store: FilesystemCellObjectStore
    keys: Mapping[str, Key]
    reg: ArtifactLocator
    locs: dict[str, Any] = field(default_factory=dict)

    def signed_dict(self, doc: Any, role: str = "upstream") -> dict[str, Any]:
        body, key = plain(doc), self.keys[role]
        return p1.sign_envelope({**body, "integrity": P1Integrity(key.key_id, self.reg).to_dict()}, _resolve_p1_prefix(body["$schema"]), key.pem)

    def sign(self, doc: Any, role: str = "upstream") -> ArtifactLocator:
        key = self.keys[role]
        return sign_and_store_envelope(self.store, plain(doc), key.pem, registry_locator=self.reg, key_id=key.key_id)[1]

    def signer(self, role: str = "upstream") -> dict[str, Any]:
        """The legacy single-signer dict shape the PR4/PR5/S13 fixture helpers expect, bound to the unified registry."""
        key = self.keys[role]
        return {"priv_pem": key.pem, "raw32": key.raw32, "key_id": key.key_id, "reg_locator": self.reg,
                "pubkey_b64": base64.b64encode(key.raw32).decode("ascii")}

    def clock(self, tag: str, now: str, lower: str, upper: str) -> ArtifactLocator:
        """A `clock_attestation/v1` signed by the pinned clock key (`issued_at` .. `valid_until` bracket `now`)."""
        return self.sign(ClockAttestation(f"clock:{tag}", now, 250, lower, upper, 600), "clock")


def make_env(tmp: Path) -> Env:
    keys = {name: Key(*make_ed25519_keypair(tmp / "keys", name)) for name in ROLE_NAMES}
    store = FilesystemCellObjectStore(tmp / "store")
    return Env(tmp / "store", store, keys, put_registry(store, keys, tmp / "anchor"))


def effect_chain(env: Env, spec: tuple[str, str, str], subject: Mapping[str, Any], preds: list[ArtifactLocator],
                 result: ArtifactLocator | Callable[[ArtifactLocator, ArtifactLocator], ArtifactLocator], t: tuple[str, ...],
                 roles: tuple[str, ...]) -> tuple[ArtifactLocator, ArtifactLocator]:
    """Signed authorization -> reservation -> [result] -> execution -> consumption -> effect proof; returns `(proof, result)`."""
    action, slot, tag = spec
    base = {"migration_run_context_locator": env.locs["run"].to_dict(), "action": action, "dag_slot": slot}
    link: dict[str, Any] = {"single_use_nonce": f"nonce-{tag}-0001"}
    auth = env.sign({"$schema": AuthorizationReceipt.SCHEMA, **base, **link, "authorization_id": f"auth:{tag}", "subject": dict(subject),
                     "parameters_digest": SHA, "approving_principal_ref": OPERATOR, "issued_at_utc": t[0], "valid_until_utc": t[1],
                     "predecessor_locators": [p.to_dict() for p in sort_artifact_locators(preds, allow_empty=True, field_name="p")]}, roles[0])
    link["authorization_locator"] = auth.to_dict()
    resv = env.sign({"$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "subject": dict(subject), "reservation_id": f"resv:{tag}",
                     "authorization_receipt_digest": auth.content_digest, "reservation_status": "consumed", "in_doubt_reason": None,
                     "reserved_at_utc": t[2]}, roles[1])
    res = result(auth, resv) if callable(result) else result
    exe = env.sign({"$schema": ExecutionReceipt.SCHEMA, **base, **link, "subject": dict(subject), "execution_id": f"exec:{tag}",
                    "reservation_locator": resv.to_dict(), "execution_status": "succeeded", "action_result_locator": res.to_dict(),
                    "executed_at_utc": t[3]}, roles[2])
    cons = env.sign({"$schema": AuthorizationConsumptionRecord.SCHEMA, **base, **link, "consumption_id": f"cons:{tag}",
                     "authorization_receipt_digest": auth.content_digest, "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(),
                     "consumption_status": "consumed", "consumed_at_utc": t[4]}, roles[3])
    proof = env.sign({"$schema": EffectProof.SCHEMA, **base, "effect_proof_id": f"proof:{tag}", "authorization_locator": auth.to_dict(),
                      "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
                      "action_result_locator": res.to_dict(), "verified_at_utc": t[5]}, roles[4])
    return proof, res


def s15_roles(executor: str, authorizer: str = "readiness_authorizer") -> tuple[str, ...]:
    return (authorizer, "reservation_service", executor, "consumption_ledger", "readiness_builder")


def seed_run_context(env: Env) -> None:
    """Gate-2 authority policy -> protected merge evidence -> signed Gate-2 receipt -> migration run context."""
    sg, adr, reg = env.signer(), seam._ADR_IDENTITY, env.reg.to_dict()
    pol = env.sign(gov_artifacts.build_gate2_authority_policy(adr["repository"], "refs/heads/main", adr["path"], "sha256:" + "4" * 64,
                                                              ["principal:ronaldo"], reg, sg["key_id"]))
    merge = env.sign(gov_artifacts.build_protected_merge_evidence(
        repository=adr["repository"], protected_branch="main", pr_number=1, reviewed_head_sha="9" * 40, protected_merge_sha=adr["commit_sha"],
        adr_git_identity=adr, required_ci_results=[{"check": "pytest", "status": "success"}],
        exact_head_review_evidence=[{"reviewer": "principal:ronaldo", "reviewed_head_sha": "9" * 40, "state": "APPROVED"}],
        branch_protection_policy={"locator": pol.to_dict(), "digest": pol.content_digest}, signer_key_id=sg["key_id"], registry_locator=reg,
        branch_protection_verified=True))
    env.locs["gate2"] = env.sign(gov_artifacts.build_gate2_receipt(
        approved_adr_git_identity=adr, legacy_source_identity=gov_scope.LEGACY_SOURCE_IDENTITY, protected_merge_evidence_locator=merge.to_dict(),
        protected_merge_sha=adr["commit_sha"], gate2_authority_policy_locator=pol.to_dict(), approver_principal_ref="principal:ronaldo",
        approved_at_utc="2026-09-01T12:00:00Z", key_registry_snapshot_locator=reg, signer_key_id=sg["key_id"]))
    env.locs["run"] = env.sign(gov_artifacts.build_migration_run_context(
        gate2_receipt_locator=env.locs["gate2"].to_dict(), approved_adr_git_identity=adr, legacy_source_identity=gov_scope.LEGACY_SOURCE_IDENTITY,
        tenant_ref=TENANT, cell_ref=CELL, run_id="run:s15-pass-001", created_at_utc="2026-09-02T00:00:00Z", key_registry_snapshot_locator=reg,
        signer_key_id=sg["key_id"]))


def seed_build_chain(env: Env) -> None:
    """Real decomposition head/manifest, legacy seam contract/release, canonical 7A/GOV1 chain, consumer contracts, tripartite target."""
    sg, run, lc = env.signer(), env.locs["run"], env.locs
    lc["dm_head"], lc["dm"] = seam.build_real_decomp_artifacts(env.store, sg)
    _, lc["seam_contract"], lc["release_model"], lc["release"], lc["seam_bytes"] = seam.build_legacy_seam_artifacts(
        env.store, sg, run, lc["dm_head"], lc["dm"])
    env.store.put_bytes(lc["seam_bytes"])
    real_7a = seam.build_valid_7a_world

    def build_7a(**kw: Any) -> Any:  # the 7A world's private evidence, really signed and copied into the shared store
        w7a = real_7a(**kw)
        for loc, doc in w7a.store.items():
            env.store.put_json_artifact(loc.artifact_type, doc)
        return w7a

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(t7a, "_sign_env", env.signed_dict)
        mp.setattr(t7a, "_RUN_CTX_LOC", run)
        mp.setattr(seam, "build_valid_7a_world", build_7a)
        lc["can"] = seam.build_canonical_chain(env.store, sg, run)
    lc["cons"] = seam.build_consumer_artifacts(env.store, sg, run)
    lc["target"] = seam.build_tripartite_target(env.store, rel_s=lc["release_model"], rel_loc=lc["release"], con_loc=lc["seam_contract"],
                                                can=lc["can"], cons=lc["cons"])


def seed_activation(env: Env) -> None:
    """Real Step-2 evidence and the legacy live-read activation receipt bound to the real build / seam / consumer chain."""
    lc, cons = env.locs, env.locs["cons"]
    step2 = {"$schema": "smart_ads/legacy_step2_implementation_evidence/v1", **s12.build_step2_envelope(env.reg, resolved_at_utc="2026-10-29T00:00:00Z")}
    lc["step2"] = env.sign(step2)
    can = lc["can"]
    lc["act"] = env.sign(SmartAdsLiveReadActivationReceipt(
        "activation-s15", True, lc["run"], can["prov_loc"], can["whl_obj"].wheel_digest, lc["release"], lc["release"].content_digest,
        CONSUMER_REPOSITORY, cons["c_sha"], cons["del_loc"], cons["del_loc"].content_digest, cons["ff_loc"], cons["ff_loc"].content_digest,
        SCOPE, "principal:ops-lead", lc["step2"], lc["step2"].content_digest, "2026-10-30T00:00:00Z", "2026-12-31T00:00:00Z"))
    lc["decision"] = env.sign({"$schema": "smart_ads/delivery_mode_decision_receipt/v1", "gate2_receipt_locator": lc["gate2"].to_dict(),
                               "approved_adr_git_identity": seam._ADR_IDENTITY, "run_context_locator": lc["run"].to_dict(),
                               "delivery_mode": "manual", "decided_by_principal_ref": "principal:owner",
                               "decided_at_utc": "2026-11-01T00:00:00Z"}, "delivery_decision_owner")


def seed_pre_cutover(env: Env) -> None:
    """Slot 7 workload identity and slot 8 deployment configuration chains (signer-pinned, exact predecessors)."""
    lc, cons, cfg = env.locs, env.locs["cons"], "sha256:" + "d" * 64
    wi_res = env.sign(WorkloadIdentityExecutionResult(lc["run"], TENANT, CELL, SHA, "principal:wi", "VERIFIED", WI_T[3]),
                      "workload_identity_verifier")
    wi_subject = WorkloadIdentityTarget(lc["run"], TENANT, CELL, SHA, "principal:wi", lc["act"]).to_dict()
    lc["wi"], _ = effect_chain(env, ("workload_identity_provision", "workload_identity_effect_proof", "wi"), wi_subject, [lc["act"]], wi_res,
                               WI_T, s15_roles("workload_identity_verifier"))
    lc["dep_res"] = env.sign(DeploymentConfigExecutionResult(
        lc["run"], TENANT, CELL, cfg, "runtime:hermes-prod", CONSUMER_REPOSITORY, cons["c_sha"], "release:hermes-001", "sha256:" + "c" * 64,
        "VERIFIED", DEP_T[3]), "deployment_verifier")
    dep_subject = DeploymentTarget(lc["run"], lc["wi"], TENANT, CELL, cfg, "runtime:hermes-prod").to_dict()
    lc["dep"], _ = effect_chain(env, ("deployment_config_apply", "deployment_config_effect_proof", "dep"), dep_subject, [lc["wi"]],
                                lc["dep_res"], DEP_T, s15_roles("deployment_verifier"))


def consumer_readback(env: Env, captured: str, clock_loc: ArtifactLocator) -> ArtifactLocator:
    """A `ConsumerDeploymentReadback` replaying the real consumer contracts, bound to the slot-8 deployment result."""
    rb: ConsumerDeploymentReadback = env.locs["cons"]["rb_s"]
    return env.sign(replace(rb, deployment_config_result_locator=env.locs["dep_res"], captured_at_utc=captured,
                            clock_attestation_locator=clock_loc, capture_replay_digest="", integrity=None), "clock")


def seed_driver(env: Env) -> None:
    """Real Pipeboard driver contract (real pinned git members), private registry snapshot and admission clock."""
    lc = env.locs
    lc["reg_snap"], lc["driver"], lc["op_clock"] = pr4._store_driver_and_registry(env.store, env.signer(), signed=True)
    lc["adm_clock"] = env.clock("adm-7b", "2026-11-11T04:05:00.000000Z", "2026-11-11T04:04:50Z", "2026-11-11T04:05:30Z")


def seed_gate3(env: Env, *, use_runtime_digests: bool = False) -> None:
    """Certification-role Gate-3 selection matching the 7B driver contract, canonical query, scope and freshness window."""
    lc, put, driver = env.locs, env.sign, env.locs["driver"]
    fresh = put(Gate3FreshnessProfile("gate3-freshness-s15", "principal:gate3-owner", 900, 1000, 60, "2026-11-01T00:00:00Z", "2027-11-01T00:00:00Z"))
    official, versions = s12._official_sources(put), ("v20.0", "v21.0")
    ident = Gate3ReferenceClientIdentity(s12._CLIENT_NAME, s12._CLIENT_VERSION, s12._digest("sdk-wheel"))
    schema, mapping = s12._digest("schema-bundle"), s12._digest("resource-mapping")
    if use_runtime_digests:
        from smart_ads.contracts.schemas import compute_schema_bundle_digest
        schema = compute_schema_bundle_digest()
        mapping = env.store.get_json_artifact(lc["reg_snap"])["resource_mapping_contract_digest"]
    lc["fp_contract"] = fp = Gate3CertificationFingerprintContract(
        "v21.0", ident.digest(), official_source_locators_digest(official), driver.content_digest, b7b.QUERY_DIGEST, s12._digest("parser"),
        s12._digest("adapter"), s12._digest("mapping"), schema, mapping, SCOPE)
    packet = put(Gate3EvidencePacket(lc["run"], fresh, SCOPE, b7b.QUERY_DIGEST, driver, driver.content_digest, official,
                                     official_source_locators_digest(official), versions, supported_versions_observed_digest(versions),
                                     *GATE3_WINDOW, "principal:gate3-verifier"))
    lc["gate3"] = put(Gate3SelectionReceipt(
        migration_run_context_locator=lc["run"], selected_meta_api_version="v21.0", implementation_kind="official_sdk",
        reference_client_identity=ident, selection_status="selected", certification_fingerprint=fp, revalidated_at_utc=GATE3_WINDOW[0],
        maximum_age_seconds=900, valid_until_utc=GATE3_WINDOW[1], freshness_profile_locator=fresh, candidate_driver_contract_locator=driver,
        candidate_driver_contract_digest=driver.content_digest, canonical_query_digest=b7b.QUERY_DIGEST, authorized_certification_scope=SCOPE,
        evidence_packet_locator=packet, supported_versions_observed_digest=supported_versions_observed_digest(versions),
        selection_role="certification", certification_selection_locator=None))
    lc["fp"] = fp.digest()


def _7b_evidence(env: Env) -> tuple[Any, ...]:
    """Admission (real prerequisites + clock), both signed collection results and the signed tolerance profiles."""
    lc, query = env.locs, b7b.canonical_query()
    pre = PurposePrerequisiteLocators(
        purpose="live_verification_7b", legacy_step2_evidence_locator=lc["step2"], live_read_activation_receipt_locator=lc["act"],
        gate3_selection_receipt_locator=lc["gate3"], workload_identity_effect_proof_locator=lc["wi"], deployment_effect_proof_locator=lc["dep"])
    admission = replace(b7w.make_admission(query, lc["driver"], lc["reg_snap"]), clock_attestation_locator=lc["adm_clock"],
                        purpose_prerequisite_locators=pre)
    lc["admission"] = adm = env.sign(admission)
    results = {side: b7b.collection_result(b7b.facts_for(vals, side=side), side=side, retrieved_at=at,
                                           admitted_locator=adm, registry_locator=lc["reg_snap"])
               for side, vals, at in (("candidate", b7b.CANDIDATE_VALUES, b7b.CANDIDATE_AT), ("reference", b7b.BASE_VALUES, b7b.REFERENCE_AT))}
    lc["results"] = {side: env.sign(res) for side, res in results.items()}
    signed = {side: type(res).from_dict(env.store.get_json_artifact(lc["results"][side]), require_signed=True) for side, res in results.items()}
    kw = {"gate3": lc["gate3"], "run": lc["run"], "signed": False, "query_digest": query.canonical_query_digest, "scope": SCOPE}
    raw = {b7b.IMPRESSIONS: b7b.profile_dict(b7b.IMPRESSIONS, **kw), b7b.SPEND: b7b.profile_dict(b7b.SPEND, **kw),
           b7b.CLICKS: b7b.profile_dict(b7b.CLICKS, max_abs="5", max_rel="0.050000", **kw)}
    profiles = {metric: env.signed_dict(doc) for metric, doc in raw.items()}
    for doc in profiles.values():
        env.store.put_json_artifact(doc["$schema"], doc)
    return query, signed["candidate"], signed["reference"], profiles


def seed_7b_record(env: Env, *, bind_wheel: bool = False) -> None:
    """The reconciled, re-sealed 7B record (pinned packaged projector digests) and both PR4 provider-call chains."""
    lc = env.locs
    query, cand, ref, profiles = _7b_evidence(env)
    rec = b7b.reconcile(cand, ref, profiles, gate3_selection_locator=lc["gate3"], migration_run_context_locator=lc["run"])
    fp = lc["fp_contract"].to_dict()
    locators = {"driver": lc["driver"], "registry": lc["reg_snap"], "candidate_admission": lc["admission"], "reference_admission": lc["admission"]}
    candidate, reference = b7w._execution_dicts(locators=locators, cand=cand, ref=ref, row_count=len(rec.fact_reconciliations),
                                                row_digest=b7w._row_digest(rec.fact_reconciliations), fp=fp, query=query)
    if bind_wheel:
        candidate["wheel_digest"] = lc["can"]["whl_obj"].wheel_digest
    for side, ex in (("candidate", candidate), ("reference", reference)):
        ex["native_request_projection"] = native = env.signed_dict(ex["native_request_projection"], f"{side}_execution")
        ex["native_request_digest"] = jcs_sha256(native)
    record = {**b7w._record(candidate, reference, rec, query=query), "migration_run_context_locator": lc["run"].to_dict(),
              "gate3_selection_locator": lc["gate3"].to_dict()}
    for side, t in (("candidate", CAND_T), ("reference", REF_T)):
        ex = record[f"{side}_execution"]
        subject = {"subject_kind": "provider_call_target", "migration_run_context_locator": lc["run"].to_dict(), "call_side": side,
                   "admitted_collection_locator": ex["admitted_collection_locator"], "provider_target_ref": ex["provider_target_ref"],
                   "canonical_query_digest": record["canonical_query_digest"], "tenant_ref": TENANT, "binding_ref": BINDING,
                   "registry_snapshot_locator": lc["reg_snap"].to_dict(), "account_ref": b7b.ACCOUNT, "resource_scope_ref": SCOPE,
                   "delegation_context_locator": None}
        lc[f"7b_{side}"], _ = effect_chain(env, (f"provider_call_7b_{side}", f"{side}_live_call_7b_effect_proof", f"7b-{side}"), subject,
                                           [lc["gate3"]], lc["results"][side], t, s15_roles(f"{side}_execution"))
        ex["effect_proof_locator"] = lc[f"7b_{side}"].to_dict()
    lc["rec7b"], lc["profiles"] = copy.deepcopy(record), profiles
    lc["cert7b"] = env.sign(record, "certification_7b_record")


def seed_live_certification(env: Env) -> None:
    """Initial transition -> certificate -> epoch-1 head over the 7B record, Gate-3 selection and both 7B effect proofs."""
    lc, auth = env.locs, "certification_transition_authority"
    base = {"migration_run_context_locator": lc["run"].to_dict(), "certified_fingerprint_digest": lc["fp"]}
    lc["transition"] = env.sign({"$schema": "smart_ads/live_certification_transition/v1", **base, "transition_kind": "initial",
                                 "certification_7b_locator": lc["cert7b"].to_dict(), "gate3_selection_locator": lc["gate3"].to_dict(),
                                 "candidate_effect_proof_locator": lc["7b_candidate"].to_dict(),
                                 "reference_effect_proof_locator": lc["7b_reference"].to_dict(), "previous_head_locator": None,
                                 "finalized_at_utc": "2026-11-29T00:00:00Z"}, auth)
    lc["certificate"] = env.sign({"$schema": "smart_ads/live_certification_certificate/v1", **base, "transition_locator": lc["transition"].to_dict(),
                                  "issued_at_utc": "2026-11-29T00:01:00Z", "valid_until_utc": CERT_UNTIL}, auth)
    lc["head"] = env.sign({"$schema": "smart_ads/live_certification_head/v1", **base, "head_epoch": 1,
                           "transition_locator": lc["transition"].to_dict(), "certificate_locator": lc["certificate"].to_dict(),
                           "previous_head_locator": None, "published_at_utc": "2026-11-29T00:02:00Z"}, "certification_head_service")


def resolved_live_certification(env: Env) -> dict[str, Any]:
    """M-1: the re-resolved live certification state matching the head chain and the certified 7B query / driver / fingerprint."""
    lc, rec = env.locs, env.locs["rec7b"]
    query, cand, fp = rec["canonical_query_contract"], rec["candidate_execution"], rec["candidate_execution"]["gate3_certification_fingerprint"]
    return {"head_locator": lc["head"].to_dict(), "transition_locator": lc["transition"].to_dict(), "certificate_locator": lc["certificate"].to_dict(),
            "tenant_ref": query["tenant_ref"], "binding_ref": query["binding_ref"], "resource_scope_ref": query["resource_scope_ref"],
            "driver_id": cand["driver_id"], "driver_contract_digest": cand["driver_contract_digest"],
            "canonical_query_digest": rec["canonical_query_digest"], "schema_bundle_digest": fp["schema_bundle_digest"],
            "resource_mapping_contract_digest": fp["resource_mapping_contract_digest"], "certificate_issued_at_utc": "2026-11-29T00:01:00Z",
            "certificate_valid_until_utc": CERT_UNTIL, "certified_fingerprint_digest": lc["fp"], "renewal_selection_role": "certification",
            "renewal_fingerprint_digest": lc["fp"]}


def seed_operational_prereqs(env: Env) -> None:
    """Operational-read purpose prerequisites over the REAL activation, live certification chain and pre-cutover proofs."""
    lc, sg = env.locs, env.signer()
    renewal = s12.build_gate3_renewal(lc["run"], lc["driver"], lambda obj: pr4.store_model(env.store, sg, obj, signed=True)[1])
    lc["op_dctx"] = env.sign(IbviAdsDelegationContext(
        "/ibvi-ads", "conductor:hermes", "front:pinna", "profile:pinna", TENANT, BINDING, SCOPE, "smart_ads.queries.get_campaign_performance_v1",
        "sha256:" + "8" * 64, "2026-11-01T00:00:00Z", "2026-12-31T00:00:00Z", "nonce-s15-op-deleg"))
    lc["op_prereqs"] = PurposePrerequisiteLocators(
        purpose="operational_read", legacy_step2_evidence_locator=lc["step2"], live_read_activation_receipt_locator=lc["act"],
        live_certification_head_locator=lc["head"], live_certification_transition_locator=lc["transition"],
        live_certification_certificate_locator=lc["certificate"], gate3_operational_renewal_locator=renewal,
        workload_identity_effect_proof_locator=lc["wi"], deployment_effect_proof_locator=lc["dep"], delegation_context_locator=lc["op_dctx"])


def _pipeline(env: Env) -> dict[str, Any]:
    """Real PR4 catalog cuts, analytics bundle, replay execution, findings, certification record and report kit."""
    lc, sg = env.locs, env.signer()
    cat = pr4._init_catalog_cuts(env.store, sg, lc["run"], lc["reg_snap"], lc["op_prereqs"], lc["driver"], lc["op_clock"], signed=True)
    desc, rows = pr4.default_duckdb_rows()
    db = pr4.fake_duckdb_sh_bytes(version="1.2.1", describe_rows=desc, query_rows=rows)
    ana = pr4._init_analytics_bundle(env.store, sg, cat, lc["run"], lc["reg_snap"], db, "1.2.1", signed=True)
    rep = pr5w._sign_replay_and_report(env.store, sg, cat, ana)
    prov, prov_loc = seam.put_git_prov(env.store, sg, "aiconnai/smart-ads", "b" * 40, "src/smart_ads/analytics/reporting.py", b"# render")
    alg = AlgorithmProvenanceIdentity("algorithm:report-renderer-v1", "1.0.0", prov_loc, prov.repository, prov.commit_sha, prov.path,
                                      prov.git_blob_oid, prov.file_content_sha256, "cpython-3.12", ReportExecution.SCHEMA)
    gm2 = cat["gm2"]
    return {"catalog": cat["snap2"].dataset_catalog_locator, "cut": cat["cut2_loc"], "curation": gm2.curation_execution_locator,
            "pq": gm2.parquet_object_locators[0], "bundle": ana["bundle_loc"], "exec": rep["exec_loc"], "policy": ana["policy_loc"],
            "cert": rep["cert_loc"], "inv": ana["inv_loc"], "prov": prov_loc, "alg": alg}


def _report(env: Env, p: Mapping[str, Any], tag: str, read: tuple[ArtifactLocator, ArtifactLocator], executed: str, end: str) -> ArtifactLocator:
    """One seq-1 generation carrying the token's evidence under a real snapshot, and the report over it (real lineage refs)."""
    lc, pq = env.locs, p["pq"]
    gm = env.sign(GenerationManifest(lc["run"], f"gen:{tag}", pq.partition_key, None, "2026-11-01T00:00:00Z", 0, SHA, lc["reg_snap"],
                                     p["curation"], p["catalog"], (read[0],), (pq,)), "shadow_operator")
    snap_loc = env.sign(DatasetSnapshot(f"snapshot:{tag}", 1, p["catalog"], p["cut"], "2026-11-01T00:00:00Z",
                                        (ActivePartitionHead(pq.partition_key, 1, gm),)), "shadow_operator")
    snap = DatasetSnapshot.from_dict(env.store.get_json_artifact(snap_loc), require_signed=True)
    attested = (AttestedCertificationInput(CertificationInput(DerivedCertificationStatus.VERIFIED, "phase1_7b_base"), True),)
    rep_in = CanonicalReportInput(snap.snapshot_digest, SHA, f"{end}T12:00:00.000000Z", end, "result:metrics", p["inv"], p["curation"], (),
                                  attested, (), DerivedCertificationStatus.VERIFIED, False)
    return env.sign(ReportExecution(f"report:{tag}", lc["run"], snap_loc, p["bundle"], p["exec"], p["policy"], (), (p["cert"],), (read[0],),
                                    (read[1],), p["prov"], p["alg"], rep_in, render_canonical_report_result(rep_in, ()), executed,
                                    integrity=pr5._UNSIGNED), "shadow_operator")


def _read(env: Env, tag: str, day: str) -> tuple[ArtifactLocator, ArtifactLocator]:
    lc = env.locs
    ev, _ = pr4._store_op_read(env.store, env.signer("shadow_operator"), lc["run"], lc["op_prereqs"], lc["reg_snap"], lc["driver"],
                               lc["op_clock"], metric_date=day, tag=tag, clicks_val="10", collected_at="2026-11-11T03:02:00.000000Z", signed=True)
    return ev, OperationalReadEvidence.from_dict(env.store.get_json_artifact(ev), require_signed=True).effect_proof_locator


def _seed_shadow_activation(env: Env) -> None:
    """Pre-activation readback / parity, the shadow activation result and its signer-pinned shadow effect chain."""
    lc, cons = env.locs, env.locs["cons"]
    clock = env.clock("rb-s13", "2026-11-02T08:00:00.123456Z", "2026-11-02T07:59:50Z", "2026-11-02T08:00:30Z")
    readback = consumer_readback(env, "2026-11-02T08:00:00.123456Z", clock)
    can, base = lc["can"], pr5._build_seam_stack()[2]
    prov, alg_loc = seam.put_git_prov(env.store, env.signer(), "aiconnai/smart-ads", can["commit_sha"], "src/smart_ads/application/seam_parity.py", b"# seam")
    alg = AlgorithmProvenanceIdentity("algorithm:seam-parity-v1", "1.0.0", alg_loc, prov.repository, prov.commit_sha, prov.path, prov.git_blob_oid,
                                      prov.file_content_sha256, "cpython-3.12", SeamParityRecord.SCHEMA)
    lc["parity_model"] = replace(
        base, migration_run_context_locator=lc["run"], legacy_seam_release_locator=lc["release"], legacy_seam_release_digest=lc["release"].content_digest,
        seam_contract_locator=lc["seam_contract"], seam_contract_digest=lc["seam_contract"].content_digest, decomposition_manifest_head_locator=lc["dm_head"],
        decomposition_manifest_locator=lc["dm"], wheel_build_provenance_locator=can["prov_loc"], wheel_digest=can["whl_obj"].wheel_digest,
        seam_adapter_algorithm_identity=alg, evaluated_at_utc="2026-11-02T08:30:00Z")
    lc["parity"] = env.sign(lc["parity_model"], "clock")
    act = ShadowModeActivationResult(
        "act-s15", lc["run"], TENANT, BINDING, readback, cons["ff_loc"], cons["ff_loc"].content_digest, lc["op_dctx"],
        lc["op_dctx"].content_digest, lc["certificate"], lc["head"], 1, lc["fp"], lc["release"], lc["parity"], CONSUMER_REPOSITORY,
        cons["c_sha"], "/ibvi-ads", "ibvi_ads.smart_ads_read_v1", False, True, s13.ACTIVATED, s13.EXPIRES, pr5._UNSIGNED)
    lc["activation_model"], lc["activation"], lc["s13_readback"] = act, env.sign(act, "shadow_executor"), readback
    preds = [lc["cert7b"], lc["head"], lc["release"], lc["parity"], readback, lc["op_dctx"]]
    times = ("2026-11-02T09:00:00Z", s13.EXPIRES, "2026-11-02T09:01:00Z", "2026-11-02T09:02:00Z", "2026-11-02T09:02:30Z", "2026-11-02T09:03:00Z")
    roles = tuple(SHADOW_EFFECT[r] for r in ("authorization", "reservation", "execution", "consumption", "effect_proof"))
    lc["shadow_proof"], _ = effect_chain(env, ("shadow_mode_enable", "shadow_mode_effect_proof", "shadow"), s13._shadow_subject(act), preds,
                                            lc["activation"], times, roles)


def _seed_tokens(env: Env, p: Mapping[str, Any], ctx: tuple[Any, ...]) -> tuple[list[ArtifactLocator], list[ArtifactLocator]]:
    put, daily, weekly = s13._Env(env.store, env.signer("shadow_operator")).put, [], []
    for idx in range(5):
        day, tag = (_MONDAY + datetime.timedelta(days=idx)).isoformat(), f"d{idx}"
        read = _read(env, tag, day)
        parity = env.sign(replace(env.locs["parity_model"], evaluated_at_utc=f"{day}T21:00:00.000000Z"), "clock")
        daily.append(put(DailyAcceptanceToken(
            **s13._token_common(tag, ctx, f"{day}T23:30:00.000000Z"), **s13._read_fields(read), business_date=day,
            report_execution_locator=_report(env, p, tag, read, f"{day}T22:00:00Z", day), reconciliation_locator=parity,
            operator_decision="accepted", predecessor_daily_token_locator=daily[-1] if daily else None)))
    for idx in range(4):
        start = _MONDAY + datetime.timedelta(days=7 * idx)
        end, tag = (start + datetime.timedelta(days=6)).isoformat(), f"w{idx}"
        read = _read(env, tag, end)
        weekly.append(put(WeeklyAcceptanceToken(
            **s13._token_common(tag, ctx, f"{end}T22:00:00.000000Z"), **s13._read_fields(read), week_start_date=start.isoformat(),
            week_end_date=end, draft_report_evidence_locator=_report(env, p, tag, read, f"{end}T20:00:00Z", end), operational_decision="accepted",
            predecessor_weekly_token_locator=weekly[-1] if weekly else None)))
    return daily, weekly


def seed_s13(env: Env) -> None:
    """Real S13 shadow world: activation chain, profile, 5 daily + 4 weekly tokens over real lineage, proof set, acceptance."""
    lc = env.locs
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(s13, "RUN", lc["run"])
        mp.setattr(s13, "SHA", lc["fp"])
        _seed_shadow_activation(env)
        s13env, heads = s13._Env(env.store, env.signer("shadow_operator")), SimpleNamespace(live_certification_head_locator=lc["head"])
        profile_loc, cal_loc = s13._seed_profile(s13env, heads)
        ctx = (profile_loc, cal_loc, heads)
        daily, weekly = _seed_tokens(env, _pipeline(env), ctx)
        lc["proof_set"], lc["acceptance"] = s13._seed_proof_set_and_record(s13env, ctx, lc["activation"], lc["shadow_proof"], daily, weekly)


def seed_upstream(tmp: Path) -> Env:
    """Every S11–S13 / 7B / live-certification prerequisite of the 19-slot manifest, signed into one store."""
    env = make_env(tmp)
    for seed in (seed_run_context, seed_build_chain, seed_activation, seed_pre_cutover, seed_driver, seed_gate3, seed_7b_record,
                 seed_live_certification, seed_operational_prereqs, seed_s13):
        seed(env)
    return env


__all__ = [
    "ALGOS",
    "BINDING",
    "CELL",
    "CERT_UNTIL",
    "OPERATOR",
    "ROLE_NAMES",
    "SCOPE",
    "SHA",
    "SHADOW_EFFECT",
    "SHARED_ROLLBACK",
    "TENANT",
    "Env",
    "consumer_readback",
    "effect_chain",
    "make_env",
    "plain",
    "resolved_live_certification",
    "s15_roles",
    "seed_s13",
    "seed_upstream",
]
