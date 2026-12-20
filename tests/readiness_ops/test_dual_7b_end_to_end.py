"""Dual 7B run -> signed receipts -> effect proofs -> 7B record -> full external verification (real Ed25519).

Both sides run through their own reservation service, ledger and executor over the signed S15 admission, driver
contract and registry snapshot. The only network access is the loopback mock Graph endpoint.
"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from smart_ads.application.admission import AdmittedCollectionBundle
from smart_ads.contracts import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
)
from smart_ads.contracts.schemas import AdmittedCollection, CollectionResult, compute_schema_bundle_digest
from smart_ads.domain.pipeboard_contract import PipeboardPhase1Contract
from smart_ads.domain.registry import PrivateRegistrySnapshot
from smart_ads.ports.cell_runtime import ClockAttestationPort, ResolvedGate3SelectionState
from tests.provider_runtime._fakes import FakeCredentials, FakeTransportFactory, ScriptedAuthority, ScriptedClock, ScriptedSelection, StaticAuthorizations, StaticBundles
from tests.provider_runtime._world import HEAD0, make_clock, us
from tests.readiness_ops import _signed_7b_world as world
from tests.readiness_ops._signed_7b_world import anchor_check, build_signed_7b_world, loc_of, put_as, side_documents, sign_as
from tests.readiness_ops.test_meta_transport_adapter import TOKEN, _BearerMaterializer
from tests.readiness_ops.test_pipeboard_and_meta_harness import _MockProviderServer
from tests.unit import _bundle_7b_builders as b7b, _bundle_7b_world as b7w
from tests.unit import test_application_and_ports as app
from tools.provider_runtime.executor import LiveProviderExecutor
from tools.provider_runtime.reservation_ledger import ReservationLedger
from tools.provider_runtime.reservation_service import LiveReservationService
from tools.readiness_ops import (
    Dual7BOutcome,
    Live7BSide,
    MetaReferenceBinding,
    MetaReferenceConfig,
    MetaReferenceHarness,
    MetaReferenceTransportFactory,
    reconcile_7b_outcomes,
    run_dual_7b_calls,
)
from tools.readiness_ops.cert7b_external_verify import (
    FULL_7B_STATUS,
    ExpectedReferenceDigests,
    External7BVerificationError,
    Full7BSubject,
    verify_7b_externally,
)

role_keys, signed_base = world.role_keys, world.signed_base
CLOCKS = {"candidate": ("2026-11-11T04:10:00Z", "2026-11-11T04:14:00Z", "2026-11-11T04:15:01Z"),
          "reference": ("2026-11-11T04:16:00Z", "2026-11-11T04:17:00Z", "2026-11-11T04:17:31Z")}
_SCHEMA_ROLES = {AuthorizationReservationRecord.SCHEMA: "reservation_service", AuthorizationConsumptionRecord.SCHEMA: "consumption_ledger",
                 CollectionResult.SCHEMA: "upstream"}


class _RoleSigner:
    """EnvelopeSignerPort signing each envelope with the registry role that owns its schema, then storing it."""

    def __init__(self, w: SimpleNamespace, side: str) -> None:
        self._w, self._roles = w, {**_SCHEMA_ROLES, ExecutionReceipt.SCHEMA: f"{side}_execution"}

    def sign_and_store(self, envelope_dict: dict[str, Any], *, domain_prefix: str) -> tuple[dict[str, Any], ArtifactLocator]:
        signed = sign_as(self._w, envelope_dict, self._roles[envelope_dict["$schema"]])
        return signed, self._w.store.put_json_artifact(signed["$schema"], signed)


def _admitted_bundle(w: SimpleNamespace) -> AdmittedCollectionBundle:
    loc = loc_of(w.record["candidate_execution"], "admitted_collection_locator")
    admitted = AdmittedCollection.from_dict(w.store.get_json_artifact(loc), require_signed=True)
    snapshot = PrivateRegistrySnapshot.from_dict(w.store.get_json_artifact(admitted.registry_snapshot_locator))
    contract = PipeboardPhase1Contract.from_dict(w.store.get_json_artifact(admitted.driver_contract_locator))
    return AdmittedCollectionBundle(admitted, loc, snapshot, contract)


def _selection(w: SimpleNamespace, bundle: AdmittedCollectionBundle) -> ResolvedGate3SelectionState:
    """Trusted resolver output for the signed selection, carrying the digests of the code and registry under test."""
    receipt = w.store.get_json_artifact(w.subject.gate3_selection_locator)
    return ResolvedGate3SelectionState(
        locator=w.subject.gate3_selection_locator, selection_role="certification", revalidated_at_utc=receipt["revalidated_at_utc"],
        valid_until_utc=receipt["valid_until_utc"], candidate_driver_contract_digest=receipt["candidate_driver_contract_digest"],
        canonical_query_digest=receipt["canonical_query_digest"], schema_bundle_digest=compute_schema_bundle_digest(),
        resource_mapping_contract_digest=bundle.registry_snapshot.resource_mapping_contract_digest,
        authorized_certification_scope=receipt["authorized_certification_scope"], certification_fingerprint_digest=w.transition["certified_fingerprint_digest"])


def _side(w: SimpleNamespace, root: Path, side: str, factory: Any, credentials: Any, ledger: ReservationLedger,
          clock: ClockAttestationPort | None = None) -> Live7BSide:
    bundle = _admitted_bundle(w)
    auth = AuthorizationReceipt.from_dict(w.store.get_json_artifact(side_documents(w, side)["authorization"]), require_signed=True)
    signer, auths = _RoleSigner(w, side), StaticAuthorizations(**{side: auth})
    shared: dict[str, Any] = dict(
        ledger=ledger, bundles=StaticBundles(bundle), selection_port=ScriptedSelection(_selection(w, bundle)), authority_port=ScriptedAuthority(HEAD0),
        clock_port=clock if clock is not None else ScriptedClock(*(make_clock(us(t), att_id=f"clock:{side}-{i}") for i, t in enumerate(CLOCKS[side]))), signer_port=signer)
    inventory = app.SpyInventoryPort(app._make_expected_inventory(
        registry_snapshot_locator=bundle.admitted.registry_snapshot_locator, campaign_refs=(b7b.REF_A, b7b.REF_B)))
    return Live7BSide(side, bundle, LiveReservationService(authorizations=auths, **shared), auths,
                      LiveProviderExecutor(credential_port=credentials, transport_factory=factory, **shared), inventory, ledger, signer)


def _candidate_factory() -> FakeTransportFactory:
    batch = app._make_default_live_batch()
    return FakeTransportFactory(batch=replace(
        batch, retrieval_context=replace(batch.retrieval_context, retrieved_at_utc=b7b.CANDIDATE_AT),
        resource_observations=(app._full_campaign_observations(b7b.REF_A, clicks="101", impressions="1000", spend_minor="50000"),
                               app._full_campaign_observations(b7b.REF_B, clicks="0", impressions="0", spend_minor="0"))))


def _graph_body() -> bytes:
    day = {"date_start": b7b.DAY, "date_stop": b7b.DAY}
    return canonicalize_jcs({"data": [{"campaign_id": "9001", **day, "clicks": "100", "impressions": "1000", "spend": "500.00"},
                                      {"campaign_id": "9002", **day, "clicks": "0", "impressions": "0", "spend": "0"}]})


def _proof(w: SimpleNamespace, done: Any) -> ArtifactLocator:
    auth = done.authorization
    return put_as(w, {
        "$schema": EffectProof.SCHEMA, "migration_run_context_locator": w.run_loc.to_dict(), "action": auth.action, "dag_slot": auth.dag_slot,
        "effect_proof_id": f"proof:live-{done.call_side}", "authorization_locator": auth.locator().to_dict(),
        "reservation_locator": done.reservation_locator.to_dict(), "execution_locator": done.finalized.execution_locator.to_dict(),
        "consumption_locator": done.finalized.consumption_locator.to_dict(), "action_result_locator": done.outcome.result_locator.to_dict(),
        "verified_at_utc": "2026-11-11T04:19:00Z"}, "readiness_builder")


def _profiles(w: SimpleNamespace) -> dict[str, dict[str, Any]]:
    docs = (w.store.get_json_artifact(loc_of(item, "tolerance_profile_locator")) for item in w.record["fact_reconciliations"])
    return {doc["canonical_metric_ref"]: doc for doc in docs}


def _sealed_subject(w: SimpleNamespace, dual: Dual7BOutcome, reconciliation: Any, native_reference: dict[str, Any]) -> Full7BSubject:
    """Build and sign the 7B record from the live outcome, exactly as an external builder would."""
    query = _admitted_bundle(w).admitted.canonical_query_contract
    ce = w.record["candidate_execution"]
    locators = {"driver": loc_of(ce, "driver_contract_locator"), "registry": loc_of(ce, "registry_snapshot_locator"),
                "candidate_admission": loc_of(ce, "admitted_collection_locator"), "reference_admission": loc_of(ce, "admitted_collection_locator")}
    sides = dict(zip(("candidate", "reference"), b7w._execution_dicts(
        locators=locators, cand=dual.candidate.outcome.result, ref=dual.reference.outcome.result, row_count=len(reconciliation.fact_reconciliations),
        row_digest=b7w._row_digest(reconciliation.fact_reconciliations), fp=w.fingerprint, query=query), strict=True))
    sides["reference"]["native_request_projection"] = native_reference
    proofs = {}
    for name, execution in sides.items():
        native = sign_as(w, execution["native_request_projection"], f"{name}_execution")
        proofs[name] = _proof(w, getattr(dual, name))
        execution.update(native_request_projection=native, native_request_digest=ArtifactLocator.for_canonical_bytes(
            native["$schema"], canonicalize_jcs(native)).content_digest, effect_proof_locator=proofs[name].to_dict())
    record = {**b7w._record(sides["candidate"], sides["reference"], reconciliation, query=query),
              "migration_run_context_locator": w.run_loc.to_dict(), "gate3_selection_locator": w.subject.gate3_selection_locator.to_dict()}
    return Full7BSubject(put_as(w, record, "certification_7b_record"), proofs["candidate"], proofs["reference"], w.run_loc, w.subject.gate3_selection_locator)


def _verify(w: SimpleNamespace, subject: Full7BSubject) -> Any:
    record = w.store.get_json_artifact(subject.record_locator)
    ce, re_ = record["candidate_execution"], record["reference_execution"]
    digests = ExpectedReferenceDigests(ce["wheel_digest"], re_["reference_workload_binary_digest"], re_["reference_code_digest"], re_["reference_run_digest"])
    return verify_7b_externally(store=w.store, signature_verifier=w.verifier, anchors=w.anchors, subject=subject, expected_fingerprint=w.fingerprint,
                                expected_reference_digests=digests, registry_anchor_check=anchor_check(w))


def collect_signed_pair(
    w: SimpleNamespace, tmp_path: Path, ledgers: dict[str, ReservationLedger], *, clock: ClockAttestationPort | None = None,
) -> tuple[Full7BSubject, Dual7BOutcome]:
    """Execute both simulated sides once, reconcile and seal their signed evidence."""
    with _MockProviderServer() as srv:
        srv.state.meta_body = _graph_body()
        assert srv.state.required_token == TOKEN
        harness = MetaReferenceHarness(MetaReferenceConfig(srv.base_url, allow_insecure_loopback_http=True))
        meta = MetaReferenceTransportFactory(harness, ledger=ledgers["reference"], retrieved_at_builder=lambda _c: b7b.REFERENCE_AT,
                                             binding=MetaReferenceBinding("99887766", {"9001": b7b.REF_A, "9002": b7b.REF_B}))
        dual = run_dual_7b_calls(
            candidate=_side(w, tmp_path, "candidate", _candidate_factory(), FakeCredentials(), ledgers["candidate"], clock),
            reference=_side(w, tmp_path, "reference", meta, _BearerMaterializer(), ledgers["reference"], clock))
        assert len(srv.state.seen_requests) == 1
    for done in (dual.candidate, dual.reference):
        stored = w.store.get_json_artifact(done.outcome.result_locator)
        assert CollectionResult.from_dict(stored, require_signed=True) == done.outcome.result
    reconciliation = reconcile_7b_outcomes(
        dual, candidate_ledger=ledgers["candidate"], reference_ledger=ledgers["reference"], harness=harness, tolerance_profiles=_profiles(w),
        gate3_selection_locator=w.subject.gate3_selection_locator, canonical_query_contract=_admitted_bundle(w).admitted.canonical_query_contract,
        authorized_certification_scope=w.fingerprint["authorized_certification_scope"], migration_run_context_locator=w.run_loc)
    assert reconciliation.bundle_outcome == "verified"
    projection = meta.built[0].native_request_projection
    assert projection is not None
    subject = _sealed_subject(w, dual, reconciliation, projection.to_dict())
    assert subject.record_locator != w.subject.record_locator
    return subject, dual


def test_live_dual_run_is_accepted_by_the_full_external_verification(signed_base: SimpleNamespace, tmp_path: Path) -> None:
    """H3: collection results signed through ``signer_port`` survive ``verify-7b-full``; unsigned copies do not."""
    w = build_signed_7b_world(signed_base)
    ledgers = {side: ReservationLedger(tmp_path / f"{side}.db") for side in ("candidate", "reference")}
    subject, dual = collect_signed_pair(w, tmp_path, ledgers)
    verdict = _verify(w, subject)
    assert verdict.status == FULL_7B_STATUS and verdict.effect_authorized is False
    assert verdict.candidate_executed_at_us == us(CLOCKS["candidate"][2]) and verdict.reference_executed_at_us == us(CLOCKS["reference"][2])

    # The reviewed defect: the same chain around an unsigned result is refused, after both calls were already consumed.
    unsigned = {k: v for k, v in w.store.get_json_artifact(dual.reference.outcome.result_locator).items() if k != "integrity"}
    proof = w.store.get_json_artifact(subject.reference_effect_proof_locator)
    unsigned_loc = w.store.put_json_artifact(CollectionResult.SCHEMA, unsigned)
    execution = put_as(w, {**w.store.get_json_artifact(loc_of(proof, "execution_locator")), "action_result_locator": unsigned_loc.to_dict()}, "reference_execution")
    consumption = put_as(w, {**w.store.get_json_artifact(loc_of(proof, "consumption_locator")), "execution_locator": execution.to_dict()}, "consumption_ledger")
    bad_proof = put_as(w, {**proof, "execution_locator": execution.to_dict(), "consumption_locator": consumption.to_dict(),
                           "action_result_locator": unsigned_loc.to_dict()}, "readiness_builder")
    record = w.store.get_json_artifact(subject.record_locator)
    record["reference_execution"]["effect_proof_locator"] = bad_proof.to_dict()
    with pytest.raises(External7BVerificationError, match="reference_collection_result: envelope is not P1-signed"):
        _verify(w, replace(subject, record_locator=put_as(w, record, "certification_7b_record"), reference_effect_proof_locator=bad_proof))
