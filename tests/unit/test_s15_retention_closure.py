"""Subproject 15 retention closure: typed parsers, closed keys and a real signed S15 DAG through the retention graph.

The world extends the real S14 world with every S15 envelope (signed) and the real workload-identity, deployment,
readiness and cutover effect chains; the manifest's 7A / 7B slots hold fixtures rebound onto real stored artifacts.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
import dataclasses
import functools
from pathlib import Path
from typing import Any

import pytest

from smart_ads.analytics import RegressionFixtureV1
from smart_ads.application import retention_service
from smart_ads.application.retention_service import build_retention_root, compute_retention_reachability_graph, verify_retention_root
from smart_ads.contracts import (
    ArtifactLocator, ClosedValidationError, ConsumerFeatureFlagContract, CutoverExecutionResult, CutoverTarget,
    DeploymentConfigExecutionResult, DeploymentTarget, Gate4FreshnessProfile, Gate4VerificationRecord, LegacySeamRelease,
    ManifestValidationRecord, MigrationManifest, P1Integrity, ReadinessAttestation, ReadinessAttestationPayload,
    ReadinessAttestationTarget, RollbackTestReceipt, TripartiteCanonicalSide, TripartiteConsumerSide, TripartiteLegacySide,
    TripartiteTarget, WheelObjectLocator, WorkloadIdentityExecutionResult, WorkloadIdentityTarget, canonicalize_jcs,
    compute_effect_proof_set_digest, compute_object_ref_set_digest, compute_resolved_graph_digest, loads_strict_json,
    validate_cutover_target_subject, validate_deployment_subject, validate_readiness_attestation_subject,
    validate_workload_identity_subject,
)
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.reconciliation import FactReconciliation, NativeRequestProjection, compute_logical_fact_reconciliation_digest
from tests.contract._s15_instances import S15_P1_TYPES, _expect, expect_line_budgets, expect_no_asserts, s15_cores, s15_instances
from tests.unit._bundle_7b_world import build_world as build_7b_world
from tests.unit.test_certification_7a_record import build_valid_7a_world
from tests.unit.test_retention_graph_and_cas import _put_signed_envelope, _put_signed_model
from tests.unit.test_s14_retention_closure import _S14World

_S15_SCHEMAS = tuple(cls.SCHEMA for cls in S15_P1_TYPES)
_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA
_EFFECT_TIMES = tuple(f"2026-12-01T{hm}:00Z" for hm in ("09:00", "12:00", "10:05", "10:06", "10:07", "10:08"))


def _transform(node: Any, on_locator: Callable[[dict[str, Any]], Any], on_str: Callable[[str], str] = str) -> Any:
    """Rebuild a JSON tree, mapping every embedded ``artifact_locator/v1`` and every other string leaf."""
    if isinstance(node, dict):
        if node.get("$schema") == _LOCATOR_SCHEMA:
            return on_locator(node)
        return {key: _transform(value, on_locator, on_str) for key, value in node.items()}
    if isinstance(node, list):
        return [_transform(item, on_locator, on_str) for item in node]
    return on_str(node) if isinstance(node, str) else node


def _locators_in(doc: Any) -> list[ArtifactLocator]:
    """Every embedded locator (top level or nested) of a JSON document."""
    found: list[ArtifactLocator] = []
    _transform(doc, lambda raw: found.append(ArtifactLocator.from_dict(raw)))
    return found


def _refresh_derived_digests(doc: dict[str, Any]) -> dict[str, Any]:
    """Recompute the 7A / 7B members that are pure functions of (rebound) child digests."""
    out = dict(doc)
    if "fixture_evidence" in out:
        registry = out["capability"]["registry_snapshot_locator"]["content_digest"]
        out["fixture_evidence"] = {**out["fixture_evidence"], "regression_fixture": RegressionFixtureV1.canonical(registry).to_dict()}
    for side in ("candidate_execution", "reference_execution"):
        if side in out:
            native = NativeRequestProjection.from_dict(out[side]["native_request_projection"])
            out[side] = {**out[side], "native_request_digest": native.native_request_digest}
    if "fact_reconciliations" in out:
        items = [FactReconciliation.from_dict(raw) for raw in out["fact_reconciliations"]]
        out["logical_fact_reconciliation_digest"] = compute_logical_fact_reconciliation_digest(items)
    return out


class _Rebinder:
    """Rebind synthetic fixture documents 1:1 (per original locator) onto real stored artifacts of the same type."""

    def __init__(self, store: Any, integrity: dict[str, Any], sources: dict[bytes, dict[str, Any]]) -> None:
        self.store, self.integrity, self.sources = store, integrity, sources
        self.pools: dict[str, list[ArtifactLocator]] = {}
        self.mapped: dict[bytes, ArtifactLocator] = {}
        for raw in tuple(store._blobs.values()):
            doc = _json_or_none(raw)
            if isinstance(doc, dict) and isinstance(doc.get("$schema"), str):
                self.pools.setdefault(doc["$schema"], []).append(ArtifactLocator.for_canonical_bytes(doc["$schema"], raw))
        for pool in self.pools.values():
            pool.sort(key=lambda loc: loc.content_digest)

    def locator(self, raw: dict[str, Any]) -> ArtifactLocator:
        key, schema = canonicalize_jcs(raw), raw["artifact_type"]
        if key not in self.mapped:
            used = sum(loc.artifact_type == schema for loc in self.mapped.values())
            pool = self.pools.get(schema, [])
            if used < len(pool) or (pool and key not in self.sources):
                self.mapped[key] = pool[used % len(pool)]
            elif schema in retention_service._OTHER_ADR_STANDALONE_SCHEMAS:
                self.mapped[key] = self.store.put_json_artifact(schema, {"$schema": schema, "stand_in_for": raw["content_digest"]})
            else:
                self.mapped[key] = self.materialize(self.sources[key])
        return self.mapped[key]

    def materialize(self, raw_doc: dict[str, Any]) -> ArtifactLocator:
        """Store ``raw_doc`` with every child rebound, derived digests refreshed and the world's integrity."""
        doc = _transform({k: v for k, v in raw_doc.items() if k != "integrity"}, lambda raw: self.locator(raw).to_dict())
        table = {ArtifactLocator.from_dict(_json_or_none(k)).content_digest: v.content_digest for k, v in self.mapped.items()}
        doc = _transform(doc, dict, lambda text: functools.reduce(lambda acc, pair: acc.replace(*pair), table.items(), text))
        doc = {**_refresh_derived_digests(doc), "integrity": self.integrity}
        retention_service._schema_parsers()[doc["$schema"]](doc, False)
        return self.store.put_json_artifact(doc["$schema"], doc)


def _json_or_none(raw: bytes) -> Any:
    try:
        return loads_strict_json(raw)
    except (ClosedValidationError, ValueError, UnicodeDecodeError):
        return None


# ------------------------------------------------------------------ parser registration / closed keys


def test_s15_schemas_are_typed_parsers_not_standalone_stand_ins() -> None:
    parsers = retention_service._schema_parsers()
    _expect(len(_S15_SCHEMAS) == len(set(_S15_SCHEMAS)) == 9, "expected 9 distinct S15 schemas")
    for cls in S15_P1_TYPES:
        _expect(cls.SCHEMA in parsers, f"{cls.SCHEMA} has no typed parser")
        _expect(cls.SCHEMA not in retention_service._OTHER_ADR_STANDALONE_SCHEMAS, f"{cls.SCHEMA} is a standalone stand-in")


@pytest.mark.parametrize("cls", S15_P1_TYPES, ids=lambda c: c.__name__)
def test_retention_parser_is_typed_and_closed(cls: type[Any]) -> None:
    """Accepts the valid instance; rejects an extra key, a missing core key, and unsigned input when required."""
    parser = retention_service._schema_parsers()[cls.SCHEMA]
    doc = s15_instances()[cls.SCHEMA].to_dict()
    _expect(type(parser(doc, False)) is cls, "parser must return the typed class")
    victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
    for bad, signed in (({**doc, "extra_field": 1}, False), ({k: v for k, v in doc.items() if k != victim}, False), (doc, True)):
        with pytest.raises(ClosedValidationError):
            parser(bad, signed)


def test_retention_closure_module_hygiene() -> None:
    expect_no_asserts(Path(__file__))
    expect_line_budgets(Path(__file__))


# ------------------------------------------------------------------ real signed S15 retention world


class _S15World:
    """Real S14 world extended with the full, signed S15 manifest -> attestation -> Gate 4 -> cutover chain."""

    def __init__(self) -> None:
        w14 = _S14World()
        self.w14, self.s13, self.rw = w14, w14.s13, w14.s13.rw
        self.store, self.run, self.key_reg = w14.store, w14.run, self.rw.key_reg_loc
        self.cores, self.refs, self.chains = s15_cores(), {}, {}
        self.cert7a, self.cert7b = self._put_certifications()
        self._put_pre_cutover()
        self._put_manifest_and_record()
        self._put_readiness()
        self._put_gate4()
        self._put_cutover()

    def put(self, cls: type[Any], core: dict[str, Any]) -> ArtifactLocator:
        """Sign and store ``core`` as ``cls`` after a strict, signed re-parse."""
        signed, loc = _put_signed_envelope(self.store, cls.SCHEMA, core, self.key_reg)
        cls.from_dict(signed, require_signed=True)
        self.cores[cls.SCHEMA], self.refs[cls.SCHEMA] = signed, loc
        return loc

    def bare(self, cls: type[Any]) -> dict[str, Any]:
        return {k: v for k, v in self.cores[cls.SCHEMA].items() if k != "integrity"}

    def sign(self, cls: type[Any], doc: dict[str, Any]) -> ArtifactLocator:
        return _put_signed_envelope(self.store, cls.SCHEMA, doc, self.key_reg)[1]

    def core(self, cls: type[Any], **overrides: Any) -> dict[str, Any]:
        base = {k: v for k, v in s15_cores()[cls.SCHEMA].items() if k != "integrity"}
        out = {**base, "migration_run_context_locator": self.run.to_dict()} if "migration_run_context_locator" in base else base
        return {**out, **{k: v.to_dict() if isinstance(v, ArtifactLocator) else v for k, v in overrides.items()}}

    def _signed(self, schema: str, base: dict[str, Any], body: dict[str, Any]) -> ArtifactLocator:
        return _put_signed_envelope(self.store, schema, {**base, **body}, self.key_reg)[1]

    def authorize(self, action: str, slot: str, subject: dict[str, Any], tag: str) -> dict[str, Any]:
        """Signed authorization + consumed reservation for ``action`` over ``subject``."""
        issued, until, reserved = _EFFECT_TIMES[:3]
        base = {"migration_run_context_locator": self.run.to_dict(), "action": action, "dag_slot": slot}
        auth = self._signed(AuthorizationReceipt.SCHEMA, base, {
            "authorization_id": f"auth:{tag}", "subject": subject, "parameters_digest": "sha256:" + "3" * 64,
            "predecessor_locators": [], "approving_principal_ref": "principal:ops-01", "single_use_nonce": f"nonce-{tag}",
            "issued_at_utc": issued, "valid_until_utc": until,
        })
        link = {"authorization_locator": auth.to_dict(), "single_use_nonce": f"nonce-{tag}", "subject": subject}
        resv = self._signed(AuthorizationReservationRecord.SCHEMA, base, {
            **link, "reservation_id": f"resv:{tag}", "authorization_receipt_digest": auth.content_digest,
            "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": reserved,
        })
        return {"base": base, "link": link, "tag": tag, "auth": auth, "resv": resv}

    def complete(self, chain: dict[str, Any], result: ArtifactLocator) -> ArtifactLocator:
        """Execution, consumption and effect proof closing ``chain`` over the stored ``result``."""
        base, link, tag, auth, resv = (chain[k] for k in ("base", "link", "tag", "auth", "resv"))
        executed, consumed, verified = _EFFECT_TIMES[3:]
        execution = self._signed(ExecutionReceipt.SCHEMA, base, {
            **link, "execution_id": f"exec:{tag}", "reservation_locator": resv.to_dict(), "execution_status": "succeeded",
            "action_result_locator": result.to_dict(), "executed_at_utc": executed,
        })
        cons = self._signed(AuthorizationConsumptionRecord.SCHEMA, base, {
            "consumption_id": f"cons:{tag}", "authorization_locator": auth.to_dict(), "authorization_receipt_digest": auth.content_digest,
            "reservation_locator": resv.to_dict(), "execution_locator": execution.to_dict(), "single_use_nonce": link["single_use_nonce"],
            "consumption_status": "consumed", "consumed_at_utc": consumed,
        })
        proof = self._signed(EffectProof.SCHEMA, base, {
            "effect_proof_id": f"proof:{tag}", "authorization_locator": auth.to_dict(), "reservation_locator": resv.to_dict(),
            "execution_locator": execution.to_dict(), "consumption_locator": cons.to_dict(),
            "action_result_locator": result.to_dict(), "verified_at_utc": verified,
        })
        self.chains[tag] = {**chain, "execution": execution, "consumption": cons, "proof": proof}
        return proof

    def _put_certifications(self) -> tuple[ArtifactLocator, ArtifactLocator]:
        world_7a, world_7b = build_valid_7a_world(), build_7b_world()
        sources = {canonicalize_jcs(loc.to_dict()): doc for loc, doc in world_7a.store.items()}
        for profile in world_7b.kwargs["tolerance_profiles"].values():
            sources[canonicalize_jcs(ArtifactLocator.for_canonical_bytes(profile["$schema"], canonicalize_jcs(profile)).to_dict())] = profile
        self.rebinder = _Rebinder(self.store, self.w14.integrity, sources)
        return self.rebinder.materialize(world_7a.record.to_dict()), self.rebinder.materialize(world_7b.record)

    def _put_pre_cutover(self) -> None:
        wi = self.core(WorkloadIdentityExecutionResult)
        wi_loc = self.put(WorkloadIdentityExecutionResult, wi)
        wi_subject = WorkloadIdentityTarget.from_dict({
            "subject_kind": "workload_identity_target", "migration_run_context_locator": wi["migration_run_context_locator"],
            "tenant_ref": wi["tenant_ref"], "cell_ref": wi["cell_ref"], "workload_identity_spec_digest": wi["workload_identity_spec_digest"],
            "target_principal_ref": wi["provisioned_principal_ref"],
            "live_read_activation_receipt_locator": self.rw.prereqs.live_read_activation_receipt_locator.to_dict(),
        })
        validate_workload_identity_subject(wi_subject, WorkloadIdentityExecutionResult.from_dict(self.cores[wi["$schema"]]))
        self.wi_proof = self.complete(self.authorize("workload_identity_provision", "workload_identity_effect_proof", wi_subject.to_dict(), "s15-wi"), wi_loc)
        dep = self.core(DeploymentConfigExecutionResult, consumer_commit_sha=self.w14.identity["consumer_commit_sha"])
        dep_loc = self.put(DeploymentConfigExecutionResult, dep)
        dep_subject = DeploymentTarget.from_dict({
            "subject_kind": "deployment_target", "migration_run_context_locator": dep["migration_run_context_locator"],
            "workload_identity_effect_proof_locator": self.wi_proof.to_dict(), "tenant_ref": dep["tenant_ref"], "cell_ref": dep["cell_ref"],
            "deployment_configuration_digest": dep["deployment_configuration_digest"], "target_runtime_ref": dep["target_runtime_ref"],
        })
        validate_deployment_subject(dep_subject, DeploymentConfigExecutionResult.from_dict(self.cores[dep["$schema"]]))
        self.dep_proof = self.complete(self.authorize("deployment_config_apply", "deployment_config_effect_proof", dep_subject.to_dict(), "s15-dep"), dep_loc)

    def _tripartite(self) -> TripartiteTarget:
        info = self.s13.seam_info
        release = LegacySeamRelease.from_dict(self.store.get_json_artifact(info["r_loc"]))
        legacy = TripartiteLegacySide("mbras-tech/mbras-campaigns", "1" * 40, info["r_loc"], release.seam_git_artifact, info["c_loc"], info["c_loc"].content_digest)
        wheel = WheelObjectLocator.for_wheel_bytes(self.rw.wheel_bytes)
        canonical = TripartiteCanonicalSide("aiconnai/smart-ads", "b" * 40, wheel, wheel.wheel_digest, self.rw.wheel_prov_loc)
        flag = ConsumerFeatureFlagContract.from_dict(self.store.get_json_artifact(self.s13.flag_loc))
        consumer = TripartiteConsumerSide(flag.consumer_repository, flag.consumer_commit_sha, flag.adapter_git_artifact,
                                          flag.feature_flag_git_artifact, self.s13.flag_loc, self.s13.deleg_contract_loc, "sha256:" + "4" * 64)
        return TripartiteTarget(legacy, canonical, consumer)

    def _slots(self) -> dict[str, ArtifactLocator]:
        prereqs, s13, w14 = self.rw.prereqs, self.s13, self.w14
        cert7b = self.store.get_json_artifact(self.cert7b)
        return {
            "decomposition_manifest": self.rebinder.pools["smart_ads/decomposition_manifest/v1"][0],
            "delivery_mode_decision": self._stand_in("smart_ads/delivery_mode_decision_receipt/v1"),
            "legacy_live_read_activation": prereqs.live_read_activation_receipt_locator,
            "gov1_convergence": self._stand_in("smart_ads/gov1_convergence_record/v1"), "certification_7a": self.cert7a,
            "gate3_selection": prereqs.gate3_operational_renewal_locator, "workload_identity_effect_proof": self.wi_proof,
            "deployment_config_effect_proof": self.dep_proof,
            "candidate_live_call_7b_effect_proof": ArtifactLocator.from_dict(cert7b["candidate_execution"]["effect_proof_locator"]),
            "reference_live_call_7b_effect_proof": ArtifactLocator.from_dict(cert7b["reference_execution"]["effect_proof_locator"]),
            "certification_7b": self.cert7b, "live_certification_transition": prereqs.live_certification_transition_locator,
            "live_certification_certificate": prereqs.live_certification_certificate_locator, "seam_parity": s13.parity_loc,
            "shadow_mode_effect_proof": s13.effect_proof_loc, "shadow_acceptance": s13.record_loc,
            "operational_read_proof_set": s13.proof_set_loc, "rollback_test_effect_proof": w14.chain[EffectProof.SCHEMA],
            "rollback_test_receipt": w14.refs[RollbackTestReceipt.SCHEMA],
        }

    def _stand_in(self, schema: str) -> ArtifactLocator:
        return _put_signed_envelope(self.store, schema, {"migration_run_context_locator": self.run.to_dict()}, self.key_reg)[1]

    def _put_manifest_and_record(self) -> None:
        self.slots = self._slots()
        slots = [{"slot": name, "locator": loc.to_dict()} for name, loc in self.slots.items()]
        manifest = self.put(MigrationManifest, self.core(
            MigrationManifest, live_certification_head_locator=self.rw.prereqs.live_certification_head_locator,
            tripartite_target=self._tripartite().to_dict(), prerequisite_locators=slots,
        ))
        self.manifest_digest = self.cores[MigrationManifest.SCHEMA]["integrity"]["content_digest"]
        resolved = sorted({canonicalize_jcs(loc.to_dict()): loc for loc in (self.run, manifest, *self.slots.values())}.items())
        resolved_locs = tuple(loc for _, loc in resolved)
        head = self.rw.prereqs.live_certification_head_locator
        effects = [loc for loc in self.slots.values() if loc.artifact_type == EffectProof.SCHEMA]
        self.put(ManifestValidationRecord, self.core(
            ManifestValidationRecord, manifest_locator=manifest, manifest_digest=self.manifest_digest,
            observed_live_certification_head_locator=head, observed_live_certification_head_digest=head.content_digest,
            clock_attestation_locator=self.w14.clock, resolved_locator_set=[loc.to_dict() for loc in resolved_locs],
            resolved_graph_digest=compute_resolved_graph_digest(resolved_locs), effect_proof_set_digest=compute_effect_proof_set_digest(effects),
            rollback_receipt_digest=self.slots["rollback_test_receipt"].content_digest,
        ))

    def _bound(self) -> dict[str, Any]:
        record = self.cores[ManifestValidationRecord.SCHEMA]
        mvr = self.refs[ManifestValidationRecord.SCHEMA]
        return {
            "manifest_locator": self.refs[MigrationManifest.SCHEMA].to_dict(), "manifest_digest": self.manifest_digest,
            "manifest_validation_record_locator": mvr.to_dict(), "manifest_validation_record_digest": mvr.content_digest,
            **{k: record[k] for k in ("resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest")},
        }

    def _put_readiness(self) -> None:
        payload = self.put(ReadinessAttestationPayload, self.core(ReadinessAttestationPayload, **self._bound()))
        subject = ReadinessAttestationTarget.from_dict({
            "subject_kind": "readiness_attestation_target", "migration_run_context_locator": self.run.to_dict(),
            "readiness_attestation_payload_locator": payload.to_dict(), "readiness_attestation_payload_digest": payload.content_digest,
            **self._bound(),
        }).to_dict()
        chain = self.authorize("readiness_attestation_sign", "readiness_attestation_effect_proof", subject, "s15-readiness")
        attestation = self.put(ReadinessAttestation, self.core(
            ReadinessAttestation, payload_locator=payload, payload_digest=payload.content_digest,
            authorization_locator=chain["auth"], reservation_locator=chain["resv"],
        ))
        validate_readiness_attestation_subject(subject, self.cores[ReadinessAttestation.SCHEMA])
        self.readiness_proof = self.complete(chain, attestation)

    def _put_gate4(self) -> None:
        profile = self.put(Gate4FreshnessProfile, self.core(Gate4FreshnessProfile))
        prereqs, refs = self.rw.prereqs, self.refs
        inputs = {
            "manifest_locator": refs[MigrationManifest.SCHEMA], "manifest_validation_record_locator": refs[ManifestValidationRecord.SCHEMA],
            "readiness_attestation_payload_locator": refs[ReadinessAttestationPayload.SCHEMA],
            "readiness_attestation_locator": refs[ReadinessAttestation.SCHEMA],
            "readiness_attestation_effect_proof_locator": self.readiness_proof,
            "live_certification_head_locator": prereqs.live_certification_head_locator,
            "live_certification_certificate_locator": prereqs.live_certification_certificate_locator,
            "legacy_seam_release_locator": self.s13.seam_info["r_loc"], "gate4_freshness_profile_locator": profile,
            "migration_run_context_locator": self.run,
        }
        resolved = [loc.to_dict() for loc in sorted(inputs.values(), key=lambda loc: canonicalize_jcs(loc.to_dict()))]
        self.put(Gate4VerificationRecord, self.core(
            Gate4VerificationRecord, **{**inputs, **self._bound()}, live_certification_head_digest=prereqs.live_certification_head_locator.content_digest,
            gate4_freshness_profile_digest=profile.content_digest, clock_attestation_locator=self.w14.clock, resolved_input_locator_set=resolved,
        ))

    def _second_clock(self) -> ArtifactLocator:
        clock = ClockAttestation("clock:att-s15-pre-io", "2026-12-01T10:01:00.000000Z", 250, "2026-12-01T10:00:50Z", "2026-12-01T10:01:30Z", 30)
        return _put_signed_model(self.store, clock, self.key_reg)[1]

    def _put_cutover(self) -> None:
        prereqs, g4, readback = self.rw.prereqs, self.refs[Gate4VerificationRecord.SCHEMA], self.s13.readback_loc
        head, cert = prereqs.live_certification_head_locator, prereqs.live_certification_certificate_locator
        identity = {
            "gate4_verification_record_locator": g4, "gate4_verification_record_digest": g4.content_digest,
            **self.w14.identity, "consumer_feature_flag_contract_locator": self.s13.flag_loc,
            "ibvi_ads_delegation_contract_locator": self.s13.deleg_contract_loc, "consumer_deployment_readback_locator": readback,
            "consumer_deployment_readback_digest": readback.content_digest, "live_certification_head_locator": head,
            "live_certification_head_digest": head.content_digest,
        }
        result = self.put(CutoverExecutionResult, self.core(
            CutoverExecutionResult, **identity, reservation_clock_attestation_locator=self.w14.clock, reservation_observed_head_locator=head,
            reservation_observed_certificate_locator=cert, pre_io_clock_attestation_locator=self._second_clock(),
            pre_io_observed_head_locator=head, pre_io_observed_certificate_locator=cert,
        ))
        subject = self._cutover_subject()
        validate_cutover_target_subject(subject, CutoverExecutionResult.from_dict(self.cores[CutoverExecutionResult.SCHEMA]))
        self.cutover_proof = self.complete(self.authorize("cutover_execution", "cutover_effect_proof", subject, "s15-cutover"), result)

    def _cutover_subject(self) -> dict[str, Any]:
        result, record = self.cores[CutoverExecutionResult.SCHEMA], self.cores[Gate4VerificationRecord.SCHEMA]
        shared = {k: result[k] for k in CutoverTarget.KEYS if k in result}
        attestation, seam = self.refs[ReadinessAttestation.SCHEMA], self.s13.seam_info["r_loc"]
        bound = self._bound()
        return CutoverTarget.from_dict({
            **shared, "subject_kind": "cutover_target", **{k: bound[k] for k in bound if k.startswith("manifest")},
            "readiness_attestation_locator": attestation.to_dict(), "readiness_attestation_digest": attestation.content_digest,
            "readiness_attestation_effect_proof_locator": self.readiness_proof.to_dict(),
            "readiness_attestation_effect_proof_digest": self.readiness_proof.content_digest,
            "gate4_valid_until_utc": record["valid_until_utc"], "legacy_seam_release_locator": seam.to_dict(),
            "legacy_seam_release_digest": seam.content_digest,
            "live_certification_certificate_locator": record["live_certification_certificate_locator"],
            "live_certification_certificate_valid_until_utc": "2026-12-31T00:00:00Z",
        }).to_dict()

    def walk(self, *roots: ArtifactLocator) -> Any:
        return compute_retention_reachability_graph(roots, store=self.store, parquet_codec=self.s13.codec)


@pytest.fixture(scope="module")
def world() -> _S15World:
    """One expensive world per module; tests only append content-addressed artifacts to its store."""
    return _S15World()


def _assert_reaches(world: _S15World, root: ArtifactLocator, expected: Iterable[ArtifactLocator]) -> None:
    refs = set(world.walk(root).reachable_object_refs)
    missing = [loc.artifact_type for loc in (root, *expected) if loc.object_ref not in refs]
    _expect(not missing, f"not reached: {missing}")


def test_world_stores_every_s15_schema_signed(world: _S15World) -> None:
    for cls in S15_P1_TYPES:
        loc = world.refs[cls.SCHEMA]
        _expect(loc.artifact_type == cls.SCHEMA, f"{cls.SCHEMA} locator is mistyped")
        stored = world.store.get_json_artifact(loc)
        _expect(type(cls.from_dict(stored, require_signed=True)) is cls, f"{cls.__name__} must re-parse signed")
    _expect(set(world.chains) == {"s15-wi", "s15-dep", "s15-readiness", "s15-cutover"}, "four real S15 effect chains")
    manifest = MigrationManifest.from_dict(world.cores[MigrationManifest.SCHEMA], require_signed=True)
    _expect(manifest.integrity is not None and manifest.integrity.content_digest == world.manifest_digest, "manifest identity")
    _expect(world.manifest_digest != world.refs[MigrationManifest.SCHEMA].content_digest, "identity is not the locator digest")
    for name, loc in world.slots.items():
        _expect(manifest.slot_locator(name) == loc, f"slot {name} not bound")
        _expect(world.store.has_object(loc.object_ref), f"slot {name} is not stored")


# ------------------------------------------------------------------ closed keys through the graph walk


@pytest.mark.parametrize("cls", S15_P1_TYPES, ids=lambda c: c.__name__)
def test_walk_rejects_tampered_real_signed_envelopes(world: _S15World, cls: type[Any]) -> None:
    """Extra key, missing core key, and a signed envelope whose content digest no longer matches."""
    doc, signed = world.bare(cls), world.cores[cls.SCHEMA]
    victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
    forged = {**signed, "integrity": {**signed["integrity"], "content_digest": "sha256:" + "0" * 64}}
    cases = (
        (world.sign(cls, {**doc, "extra_field": 1}), "extra"), (world.sign(cls, {k: v for k, v in doc.items() if k != victim}), "missing"),
        (world.store.put_json_artifact(cls.SCHEMA, forged), "content_digest"),
    )
    for loc, match in cases:
        with pytest.raises(ClosedValidationError, match=match):
            world.walk(loc)


# ------------------------------------------------------------------ transitive reachability (positive)


@pytest.mark.parametrize("cls", S15_P1_TYPES, ids=lambda c: c.__name__)
def test_walk_reaches_every_declared_child_of_each_schema(world: _S15World, cls: type[Any]) -> None:
    doc = world.cores[cls.SCHEMA]
    children = _locators_in({k: v for k, v in doc.items() if k != "integrity"})
    registry = P1Integrity.from_dict(doc["integrity"]).key_registry_snapshot_locator
    _assert_reaches(world, world.refs[cls.SCHEMA], (*children, registry))


def test_manifest_walk_reaches_tripartite_children_and_rebound_7a_7b_closures(world: _S15World) -> None:
    info, rw = world.s13.seam_info, world.rw
    wheel_ref = WheelObjectLocator.for_wheel_bytes(rw.wheel_bytes).object_ref
    refs = set(world.walk(world.refs[MigrationManifest.SCHEMA]).reachable_object_refs)
    _expect(wheel_ref in refs, "embedded canonical wheel bytes must be pinned")
    _assert_reaches(world, world.refs[MigrationManifest.SCHEMA], (
        info["r_loc"], info["c_loc"], world.s13.flag_loc, world.s13.deleg_contract_loc, rw.wheel_prov_loc,
        world.cert7a, world.cert7b, *_locators_in(world.store.get_json_artifact(world.cert7b)),
    ))


def test_effect_proofs_close_over_their_results_and_predecessor_chains(world: _S15World) -> None:
    chain, refs = world.chains["s15-readiness"], world.refs
    _assert_reaches(world, world.readiness_proof, (
        refs[ReadinessAttestation.SCHEMA], refs[ReadinessAttestationPayload.SCHEMA], refs[ManifestValidationRecord.SCHEMA],
        refs[MigrationManifest.SCHEMA], chain["auth"], chain["resv"], chain["execution"], chain["consumption"],
    ))
    _assert_reaches(world, world.dep_proof, (  # the deployment subject pins the workload-identity effect proof
        refs[DeploymentConfigExecutionResult.SCHEMA], world.wi_proof, world.chains["s15-wi"]["auth"],
        refs[WorkloadIdentityExecutionResult.SCHEMA], world.rw.prereqs.live_read_activation_receipt_locator,
    ))


def test_cutover_effect_proof_reaches_all_nine_s15_schemas_and_every_chain(world: _S15World) -> None:
    closure = world.walk(world.cutover_proof)
    reached = {loc.artifact_type for loc in closure.reachable_artifact_locators}
    _expect(set(_S15_SCHEMAS) <= reached, f"S15 schemas not reached: {sorted(set(_S15_SCHEMAS) - reached)}")
    proofs = tuple(chain["proof"] for chain in world.chains.values())
    _assert_reaches(world, world.cutover_proof, (*proofs, world.w14.refs[RollbackTestReceipt.SCHEMA], world.cert7a, world.cert7b))


def test_joint_walk_is_deterministic_and_order_independent(world: _S15World) -> None:
    roots = (world.cutover_proof, world.refs[Gate4FreshnessProfile.SCHEMA], world.dep_proof)
    first, second = world.walk(*roots), world.walk(*reversed(roots))
    _expect(first.reachability_graph_digest == second.reachability_graph_digest, "graph digest must be order independent")
    _expect(first.reachable_object_refs == second.reachable_object_refs, "closure must be order independent")


def _signed_root(world: _S15World, target: ArtifactLocator, root_id: str) -> Any:
    unsigned, _ = build_retention_root(
        root_id=root_id, cell_ref=world.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=target,
        created_at_utc="2026-12-01T10:30:00Z", store=world.store, parquet_codec=world.s13.codec,
        integrity=P1Integrity(world.w14.integrity["key_id"], world.key_reg),
    )
    signed, _ = _put_signed_model(world.store, unsigned, world.key_reg)
    return signed


def test_retention_root_over_cutover_proof_pins_the_full_s15_closure(world: _S15World) -> None:
    root = _signed_root(world, world.cutover_proof, "root:s15-cutover")
    closure = verify_retention_root(root, store=world.store, parquet_codec=world.s13.codec)
    pinned = set(root.pinned_object_refs)
    _expect(pinned == set(closure.reachable_object_refs) | {world.key_reg.object_ref}, "root must pin exactly its closure")
    s15_refs = {world.refs[schema].object_ref for schema in _S15_SCHEMAS}
    _expect(s15_refs <= pinned, f"unpinned S15 objects: {sorted(s15_refs - pinned)}")


def test_retention_root_verification_fails_closed_on_a_dropped_pin(world: _S15World) -> None:
    root = _signed_root(world, world.readiness_proof, "root:s15-readiness")
    victim = world.refs[MigrationManifest.SCHEMA].object_ref
    _expect(victim in root.pinned_object_refs, "manifest must be pinned by the readiness root")
    kept = tuple(ref for ref in root.pinned_object_refs if ref != victim)
    broken = dataclasses.replace(root, pinned_object_refs=kept, pinned_object_set_digest=compute_object_ref_set_digest(kept, allow_empty=False), integrity=None)
    with pytest.raises(ClosedValidationError):
        verify_retention_root(broken, store=world.store, parquet_codec=world.s13.codec)


# ------------------------------------------------------------------ fail closed on dangling and mistyped children


_DANGLING_CASES = (
    (WorkloadIdentityExecutionResult, "migration_run_context_locator"), (DeploymentConfigExecutionResult, "migration_run_context_locator"),
    (MigrationManifest, "live_certification_head_locator"), (ManifestValidationRecord, "clock_attestation_locator"),
    (ReadinessAttestationPayload, "manifest_locator"), (ReadinessAttestation, "reservation_locator"),
    (Gate4VerificationRecord, "clock_attestation_locator"), (CutoverExecutionResult, "pre_io_clock_attestation_locator"),
)


@pytest.mark.parametrize(("cls", "field"), _DANGLING_CASES, ids=lambda v: getattr(v, "__name__", v))
def test_walk_fails_closed_when_a_signed_envelope_child_is_dangling(world: _S15World, cls: type[Any], field: str) -> None:
    doc = world.bare(cls)
    absent = ArtifactLocator.for_canonical_bytes(doc[field]["artifact_type"], canonicalize_jcs({"absent": field, "schema": cls.SCHEMA}))
    with pytest.raises(ClosedValidationError, match="missing object"):
        world.walk(world.sign(cls, {**doc, field: absent.to_dict()}))


def test_walk_fails_closed_when_a_manifest_slot_is_dangling(world: _S15World) -> None:
    doc = world.bare(MigrationManifest)
    absent = ArtifactLocator.for_canonical_bytes("smart_ads/certification_7b_record/v1", b'{"absent":"7b"}')
    slots = [{**slot, "locator": absent.to_dict()} if slot["slot"] == "certification_7b" else slot for slot in doc["prerequisite_locators"]]
    with pytest.raises(ClosedValidationError, match="missing object"):
        world.walk(world.sign(MigrationManifest, {**doc, "prerequisite_locators": slots}))


def test_walk_fails_closed_when_a_child_document_carries_a_different_schema(world: _S15World) -> None:
    payload = world.refs[ReadinessAttestationPayload.SCHEMA]  # real payload bytes addressed under the manifest type
    confused = ArtifactLocator.from_digest(MigrationManifest.SCHEMA, payload.content_digest)
    doc = {**world.bare(ManifestValidationRecord), "manifest_locator": confused.to_dict()}
    with pytest.raises(ClosedValidationError, match="'\\$schema'"):
        world.walk(world.sign(ManifestValidationRecord, doc))
