"""Shared Subprojeto-15 readiness-chain and slot-8 deployment fixtures for S16 tests."""
from __future__ import annotations

from collections.abc import Callable
import datetime
from typing import Any

from smart_ads.contracts.activation_reconciliation import CONSUMER_REPOSITORY
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, sort_artifact_locators,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.pre_cutover_effects import DEPLOYMENT_RESULT_VERIFIED_STATUS, DeploymentConfigExecutionResult, DeploymentTarget
from smart_ads.contracts.readiness_attestation import ReadinessAttestation, ReadinessAttestationPayload, ReadinessAttestationTarget
from smart_ads.contracts.readiness_manifest import ManifestValidationRecord, compute_resolved_graph_digest

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
_SHA_C = "sha256:" + "c" * 64


def _iso_us(us: int) -> str:
    return (_EPOCH + datetime.timedelta(microseconds=us)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _put_effect(
    sign_put: Callable[[dict[str, Any], str], ArtifactLocator], base: dict[str, Any], subj: dict[str, Any],
    nonce: str, preds: list[dict[str, Any]], res_loc: ArtifactLocator, roles: tuple[str, str, str], times: tuple[int, ...],
) -> tuple[ArtifactLocator, ArtifactLocator, ArtifactLocator]:
    r_auth, r_exec, r_proof = roles
    t_auth, t_exp, t_resv, t_exec, t_cons, t_proof = times
    auth = sign_put({
        "$schema": AuthorizationReceipt.SCHEMA, **base, "authorization_id": f"auth:{nonce}", "subject": subj,
        "parameters_digest": _SHA_C, "predecessor_locators": preds, "approving_principal_ref": f"principal:{nonce}",
        "single_use_nonce": nonce, "issued_at_utc": _iso_us(t_auth), "valid_until_utc": _iso_us(t_exp),
    }, r_auth)
    link = {"authorization_locator": auth.to_dict(), "single_use_nonce": nonce, "subject": subj}
    resv = sign_put({
        "$schema": AuthorizationReservationRecord.SCHEMA, **base, **link, "reservation_id": f"resv:{nonce}",
        "authorization_receipt_digest": auth.content_digest, "reservation_status": "consumed",
        "in_doubt_reason": None, "reserved_at_utc": _iso_us(t_resv),
    }, "reservation_service")
    exe = sign_put({
        "$schema": ExecutionReceipt.SCHEMA, **base, **link, "execution_id": f"exec:{nonce}",
        "reservation_locator": resv.to_dict(), "execution_status": "succeeded",
        "action_result_locator": res_loc.to_dict(), "executed_at_utc": _iso_us(t_exec),
    }, r_exec)
    cons = sign_put({
        "$schema": AuthorizationConsumptionRecord.SCHEMA, **base, "consumption_id": f"cons:{nonce}",
        "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest,
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(),
        "single_use_nonce": nonce, "consumption_status": "consumed", "consumed_at_utc": _iso_us(t_cons),
    }, "consumption_ledger")
    proof = sign_put({
        "$schema": EffectProof.SCHEMA, **base, "effect_proof_id": f"proof:{nonce}", "authorization_locator": auth.to_dict(),
        "reservation_locator": resv.to_dict(), "execution_locator": exe.to_dict(), "consumption_locator": cons.to_dict(),
        "action_result_locator": res_loc.to_dict(), "verified_at_utc": _iso_us(t_proof),
    }, r_proof)
    return proof, auth, resv


def put_deployment_config_slot(
    sign_put: Callable[[dict[str, Any], str], ArtifactLocator], refs: dict[str, ArtifactLocator], t_cut_us: int, *,
    commit_sha: str, release_id: str = "rel-s16-01", binary_sha: str = "sha256:" + "f" * 64,
) -> tuple[ArtifactLocator, ArtifactLocator]:
    """Seed slot-8 signed `DeploymentConfigExecutionResult` and its `deployment_config_apply` effect proof."""
    wi = refs.setdefault("wi", ArtifactLocator.for_canonical_bytes(EffectProof.SCHEMA, canonicalize_jcs({"tag": "workload_identity_effect_proof"})))
    dep_res = DeploymentConfigExecutionResult(
        refs["run"], "tenant:ibvi", "cell:prod-01", _SHA_C, "runtime:hermes-prod", CONSUMER_REPOSITORY,
        commit_sha, release_id, binary_sha, DEPLOYMENT_RESULT_VERIFIED_STATUS, _iso_us(t_cut_us - 80_000_000),
    )
    dep_loc = sign_put(dep_res.to_dict(), "deployment_verifier")
    refs["dep"] = dep_loc
    base = {"migration_run_context_locator": refs["run"].to_dict(), "action": "deployment_config_apply", "dag_slot": "deployment_config_effect_proof"}
    subj = DeploymentTarget(refs["run"], wi, "tenant:ibvi", "cell:prod-01", _SHA_C, "runtime:hermes-prod").to_dict()
    times = (t_cut_us - 90_000_000, t_cut_us + 200_000_000, t_cut_us - 85_000_000, t_cut_us - 75_000_000, t_cut_us - 74_000_000, t_cut_us - 70_000_000)
    proof, _, _ = _put_effect(sign_put, base, subj, "nonce-dep-s16", [wi.to_dict()], dep_loc,
                              ("readiness_authorizer", "deployment_verifier", "readiness_builder"), times)
    refs["dep_proof"] = proof
    return dep_loc, proof


def put_readiness_chain(
    sign_put: Callable[[dict[str, Any], str], ArtifactLocator], make_clk: Callable[[str, int], ArtifactLocator],
    refs: dict[str, ArtifactLocator], man_digest: str, tri_digest: str, t_cut_us: int, *,
    att_nonce: str = "nonce-att-s16", skip_mvr: bool = False,
) -> str:
    """Seed `manifest_validation_record`, `readiness_attestation_payload`, `readiness_attestation` and effect proof."""
    resolved = sort_artifact_locators((refs["run"], refs["man"], refs["head"], refs["cert"], refs["seam"]), field_name="mvr_set")
    graph_digest, mvr_ts = compute_resolved_graph_digest(resolved), t_cut_us - 50_000_000
    mvr_doc = ManifestValidationRecord(
        refs["run"], refs["man"], man_digest, refs["head"], 3, refs["head"].content_digest,
        _SHA_C, _SHA_C, _SHA_C, _SHA_C, _SHA_C, make_clk("mvr-clk", mvr_ts), _iso_us(mvr_ts),
        resolved, graph_digest, tri_digest, _SHA_C, _SHA_C, "PASS",
    ).to_dict()
    refs["mvr"] = ArtifactLocator.for_canonical_bytes(ManifestValidationRecord.SCHEMA, canonicalize_jcs(mvr_doc)) if skip_mvr else sign_put(mvr_doc, "readiness_validator")
    refs["pay"] = sign_put(ReadinessAttestationPayload(
        "pay-s16", refs["run"], refs["man"], man_digest, refs["mvr"], refs["mvr"].content_digest,
        graph_digest, tri_digest, _SHA_C, _iso_us(t_cut_us - 45_000_000), "ready_for_attestation",
    ).to_dict(), "readiness_validator")
    preds = [p.to_dict() for p in sort_artifact_locators((refs["pay"], refs["man"], refs["mvr"]), field_name="att_preds")]
    subj = ReadinessAttestationTarget(
        "readiness_attestation_target", refs["run"], refs["pay"], refs["pay"].content_digest, refs["man"], man_digest,
        refs["mvr"], refs["mvr"].content_digest, graph_digest, tri_digest, _SHA_C,
    ).to_dict()
    base = {"migration_run_context_locator": refs["run"].to_dict(), "action": "readiness_attestation_sign", "dag_slot": "readiness_attestation_effect_proof"}
    att_holder: dict[str, ArtifactLocator] = {}

    def _sign_att(doc: dict[str, Any], role: str) -> ArtifactLocator:
        if doc.get("$schema") == ExecutionReceipt.SCHEMA and "att" not in att_holder:
            auth_l = ArtifactLocator.from_dict(doc["authorization_locator"])
            resv_l = ArtifactLocator.from_dict(doc["reservation_locator"])
            att_holder["att"] = sign_put(ReadinessAttestation(refs["pay"], refs["pay"].content_digest, auth_l, resv_l, _iso_us(t_cut_us - 38_000_000), "ready").to_dict(), "readiness_attestor")
        if "att" in att_holder and "action_result_locator" in doc:
            doc = {**doc, "action_result_locator": att_holder["att"].to_dict()}
        return sign_put(doc, role)

    times = (t_cut_us - 42_000_000, t_cut_us + 200_000_000, t_cut_us - 40_000_000, t_cut_us - 36_000_000, t_cut_us - 35_500_000, t_cut_us - 35_000_000)
    placeholder = ArtifactLocator.for_canonical_bytes(ReadinessAttestation.SCHEMA, b"{}")
    proof, _, _ = _put_effect(_sign_att, base, subj, att_nonce, preds, placeholder,
                              ("readiness_authorizer", "readiness_attestation_executor", "readiness_builder"), times)
    refs["att"], refs["rep"] = att_holder["att"], proof
    return graph_digest
