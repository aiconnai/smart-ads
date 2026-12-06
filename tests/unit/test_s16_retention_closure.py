"""Subproject 16 retention closure: typed parsers, 336-hour stabilization & incident rollback graph reachability."""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application import retention_service
from smart_ads.application.readiness_manifest_slots import S15CheckContext
from smart_ads.application.readiness_manifest_verification import compute_manifest_derived_digests
from smart_ads.application.retention_service import RetentionRootSetService, build_retention_root, compute_retention_reachability_graph, head_pinned_object_refs, verify_retention_root
from smart_ads.contracts import (
    ArtifactLocator, AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, ClosedValidationError, ConsumerDeploymentReadback, ConsumerFeatureFlagContract, CutoverExecutionResult, EffectProof, ExecutionReceipt, IbviAdsDelegationContract, IncidentRollbackReceipt, IncidentRollbackResult, IncidentRollbackTarget, MigrationManifest, OperationalReadProofSet, P1Integrity, RetentionRoot, RetentionRootAdmissionProof, RetentionRootAdmissionResult, RetentionRootAdmissionTarget, RetentionRootSetCasReceipt, RetentionRootSetCasRequestProjection, RetentionRootSetHead, RollbackDrainRecord, RollbackPrestateRecord, RollbackQueryLog, RollbackToggleEvent, StabilizationHourBucket, StabilizationPeriodCompletionRecord, canonicalize_jcs, compute_object_ref_set_digest, compute_root_locator_set_digest, compute_stabilization_bucket_window, compute_stabilization_coverage_end_utc, validate_incident_rollback_target_subject,
)
from smart_ads.contracts.rollback_events import FeatureFlagAckRecord, FeatureFlagReadbackRecord
from smart_ads.contracts.rollback_protocol import jcs_id_set_digest
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s16_instances import S16_P1_TYPES, _expect, expect_line_budgets, expect_no_asserts, s16_cores, s16_instances
from tests.unit.test_retention_graph_and_cas import _put_signed_envelope, _put_signed_model
from tests.unit.test_s15_retention_closure import _S15World

_S16_SCHEMAS = tuple(cls.SCHEMA for cls in S16_P1_TYPES)
_CUTOVER_TS = "2026-12-01T10:15:30.123456Z"
_TRANSITION_TS = "2026-12-01T12:00:00.250000Z"
_DONE_TS = "2026-12-01T12:00:01.000000Z"


def test_s16_schemas_are_typed_parsers_not_standalone_stand_ins() -> None:
    parsers = retention_service._schema_parsers()
    _expect(len(_S16_SCHEMAS) == len(set(_S16_SCHEMAS)) == 4, "expected 4 distinct S16 schemas")
    _expect(len(retention_service._OTHER_ADR_STANDALONE_SCHEMAS) == 29, "expected 29 remaining standalone schemas")
    _expect(len(parsers) == 117 and "smart_ads/incident_event_stream_checkpoint/v1" not in parsers, "expected 117 total retention parsers without checkpoint")
    for cls in S16_P1_TYPES:
        _expect(cls.SCHEMA in parsers, f"{cls.SCHEMA} has no typed parser")
        _expect(cls.SCHEMA not in retention_service._OTHER_ADR_STANDALONE_SCHEMAS, f"{cls.SCHEMA} still standalone")


@pytest.mark.parametrize("cls", S16_P1_TYPES, ids=lambda c: c.__name__)
def test_retention_parser_is_typed_and_closed(cls: type[Any]) -> None:
    parser = retention_service._schema_parsers()[cls.SCHEMA]
    doc = s16_instances()[cls.SCHEMA].to_dict()
    _expect(type(parser(doc, False)) is cls, "parser must return typed class")
    victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
    for bad, signed in (({**doc, "extra_field": 1}, False), ({k: v for k, v in doc.items() if k != victim}, False), (doc, True)):
        with pytest.raises(ClosedValidationError):
            parser(bad, signed)


def test_retention_closure_module_hygiene() -> None:
    expect_no_asserts(Path(__file__))
    expect_line_budgets(Path(__file__))


class _S16World:
    """Extends signed S15 world with a 336-hour stabilization chain and an incident rollback chain."""

    def __init__(self) -> None:
        self.w15 = _S15World()
        self.w14, self.s13, self.store, self.run, self.key_reg = (
            self.w15.w14, self.w15.s13, self.w15.store, self.w15.run, self.w15.key_reg,
        )
        self.cut_loc = self.w15.refs[CutoverExecutionResult.SCHEMA]
        self.cut_doc = self.w15.cores[CutoverExecutionResult.SCHEMA]
        self.clk_loc = _put_signed_model(self.store, ClockAttestation("clock:att-s16", _CUTOVER_TS, 250, "2026-12-01T10:15:20Z", "2026-12-01T10:16:20Z", 60), self.key_reg)[1]
        self.inc_clk_loc = _put_signed_model(self.store, ClockAttestation("clock:att-s16-inc", _DONE_TS, 250, "2026-12-01T11:59:50Z", "2026-12-01T12:01:00Z", 120), self.key_reg)[1]
        self.buckets = [self._put_bucket(i, healthy=True) for i in range(336)]
        self.completion_loc, self.completion_doc = self._put_completion()
        self.bad_bucket_loc = self._put_bucket(3, healthy=False, suffix="breach")
        res_core = self._put_incident_result()
        self._put_incident_receipt(res_core)

    def _put(self, schema: str, core: dict[str, Any]) -> tuple[dict[str, Any], ArtifactLocator]:
        return _put_signed_envelope(self.store, schema, core, self.key_reg)

    def _put_bucket(self, idx: int, *, healthy: bool, suffix: str = "ok") -> ArtifactLocator:
        base = {k: v for k, v in s16_cores()[StabilizationHourBucket.SCHEMA].items() if k != "integrity"}
        start, end = compute_stabilization_bucket_window(_CUTOVER_TS, idx)
        mid = start.replace(".123456Z", ".623456Z")
        clk = self.clk_loc.to_dict()
        obs = [
            {**o, "observed_flag_key": self.cut_doc["flag_key"], "observed_flag_enabled": True, "observed_routing_target": self.cut_doc["routing_target"], "observed_at_utc": ts, "clock_attestation_locator": clk}
            for o, ts in zip(base["flag_routing_evidence"], (start, mid), strict=True)
        ]
        core = {
            **base, "bucket_id": f"stab-b-{idx:03d}-{suffix}", "migration_run_context_locator": self.run.to_dict(),
            "cutover_execution_result_locator": self.cut_loc.to_dict(), "cutover_execution_result_digest": self.cut_loc.content_digest,
            "tripartite_cutover_digest": self.cut_doc["tripartite_cutover_digest"],
            "consumer_feature_flag_contract_locator": self.w14.refs[ConsumerFeatureFlagContract.SCHEMA].to_dict(),
            "ibvi_ads_delegation_contract_locator": self.w14.refs[IbviAdsDelegationContract.SCHEMA].to_dict(),
            "flag_key": self.cut_doc["flag_key"], "routing_target": self.cut_doc["routing_target"],
            "effective_cutover_at_utc": _CUTOVER_TS, "bucket_index": idx, "bucket_start_at_utc": start, "bucket_end_at_utc": end,
            "flag_routing_evidence": obs,
            "monitor_heartbeat": {**base["monitor_heartbeat"], "healthy": healthy, "status_code": "healthy" if healthy else "unhealthy", "heartbeat_at_utc": mid, "clock_attestation_locator": clk},
            "slo_met": healthy, "evaluated_at_utc": end, "clock_attestation_locator": clk,
        }
        _, loc = self._put(StabilizationHourBucket.SCHEMA, core)
        return loc

    def _put_completion(self) -> tuple[ArtifactLocator, dict[str, Any]]:
        end = compute_stabilization_coverage_end_utc(_CUTOVER_TS)
        core = {
            "completion_id": "stab-comp-s16",
            "migration_run_context_locator": self.run.to_dict(),
            "cutover_effect_proof_locator": self.w15.cutover_proof.to_dict(),
            "cutover_execution_result_locator": self.cut_loc.to_dict(),
            "cutover_execution_result_digest": self.cut_loc.content_digest,
            "tripartite_cutover_digest": self.cut_doc["tripartite_cutover_digest"],
            "consumer_feature_flag_contract_locator": self.w14.refs[ConsumerFeatureFlagContract.SCHEMA].to_dict(),
            "ibvi_ads_delegation_contract_locator": self.w14.refs[IbviAdsDelegationContract.SCHEMA].to_dict(),
            "flag_key": self.cut_doc["flag_key"],
            "routing_target": self.cut_doc["routing_target"],
            "effective_cutover_at_utc": _CUTOVER_TS,
            "coverage_start_at_utc": _CUTOVER_TS,
            "coverage_end_at_utc": end,
            "bucket_locators": [b.to_dict() for b in self.buckets],
            "bucket_count": 336,
            "gap_count": 0,
            "completed_at_utc": end,
            "clock_attestation_locator": self.clk_loc.to_dict(),
        }
        doc, loc = self._put(StabilizationPeriodCompletionRecord.SCHEMA, core)
        return loc, doc

    def _put_incident_result(self) -> dict[str, Any]:
        rb_loc = self.w14.refs[ConsumerDeploymentReadback.SCHEMA]
        subject = IncidentRollbackTarget(
            subject_kind="incident_rollback_target",
            migration_run_context_locator=self.run,
            cutover_effect_proof_locator=self.w15.cutover_proof,
            cutover_execution_result_locator=self.cut_loc,
            cutover_execution_result_digest=self.cut_loc.content_digest,
            tripartite_cutover_digest=self.cut_doc["tripartite_cutover_digest"],
            effective_cutover_at_utc=_CUTOVER_TS,
            disqualifying_evidence_locators=(self.bad_bucket_loc,),
            rollback_prestate_locator=self.w14.refs[RollbackPrestateRecord.SCHEMA],
            consumer_repository=self.cut_doc["consumer_repository"],
            consumer_commit_sha=self.cut_doc["consumer_commit_sha"],
            consumer_deployment_readback_locator=rb_loc,
            consumer_deployment_readback_digest=rb_loc.content_digest,
            consumer_feature_flag_contract_locator=self.w14.refs[ConsumerFeatureFlagContract.SCHEMA],
            ibvi_ads_delegation_contract_locator=self.w14.refs[IbviAdsDelegationContract.SCHEMA],
            flag_key=self.cut_doc["flag_key"],
            routing_target=self.cut_doc["routing_target"],
            write_plane_and_ibvi_ads_preserved=True,
        )
        base = {"migration_run_context_locator": self.run.to_dict(), "action": "incident_rollback", "dag_slot": "incident_rollback_effect_proof"}
        _, a_loc = self._put(AuthorizationReceipt.SCHEMA, {**base, "authorization_id": "auth:s16-inc", "subject": subject.to_dict(), "parameters_digest": "sha256:" + "3" * 64, "predecessor_locators": [], "approving_principal_ref": "principal:ops-01", "single_use_nonce": "nonce-s16-inc", "issued_at_utc": "2026-12-01T11:59:00Z", "valid_until_utc": "2026-12-01T12:10:00Z"})
        link = {"authorization_locator": a_loc.to_dict(), "single_use_nonce": "nonce-s16-inc", "subject": subject.to_dict()}
        _, r_loc = self._put(AuthorizationReservationRecord.SCHEMA, {**base, **link, "reservation_id": "resv:s16-inc", "authorization_receipt_digest": a_loc.content_digest, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": "2026-12-01T11:59:30Z"})
        s_dict = {k: v for k, v in subject.to_dict().items() if k != "subject_kind"}
        res_core = {
            **s_dict, "incident_rollback_result_id": "inc-rb-res-s16",
            "toggle_event_locator": self.w14.refs[RollbackToggleEvent.SCHEMA].to_dict(), "feature_flag_ack_locator": self.w14.refs[FeatureFlagAckRecord.SCHEMA].to_dict(),
            "rollback_drain_locator": self.w14.refs[RollbackDrainRecord.SCHEMA].to_dict(), "feature_flag_readback_locator": self.w14.refs[FeatureFlagReadbackRecord.SCHEMA].to_dict(),
            "final_flag_enabled": False, "effective_legacy_path_transition_at_utc": _TRANSITION_TS, "completed_at_utc": _DONE_TS, "clock_attestation_locator": self.inc_clk_loc.to_dict(),
        }
        self.res_doc, self.res_loc = self._put(IncidentRollbackResult.SCHEMA, res_core)
        validate_incident_rollback_target_subject(subject, IncidentRollbackResult.from_dict(self.res_doc, require_signed=True))
        _, e_loc = self._put(ExecutionReceipt.SCHEMA, {**base, **link, "execution_id": "exec:s16-inc", "reservation_locator": r_loc.to_dict(), "execution_status": "succeeded", "action_result_locator": self.res_loc.to_dict(), "executed_at_utc": "2026-12-01T12:00:02Z"})
        _, c_loc = self._put(AuthorizationConsumptionRecord.SCHEMA, {**base, "consumption_id": "cons:s16-inc", "authorization_locator": a_loc.to_dict(), "authorization_receipt_digest": a_loc.content_digest, "reservation_locator": r_loc.to_dict(), "execution_locator": e_loc.to_dict(), "single_use_nonce": "nonce-s16-inc", "consumption_status": "consumed", "consumed_at_utc": "2026-12-01T12:00:03Z"})
        self.inc_proof = self._put(EffectProof.SCHEMA, {**base, "effect_proof_id": "proof:s16-inc", "authorization_locator": a_loc.to_dict(), "reservation_locator": r_loc.to_dict(), "execution_locator": e_loc.to_dict(), "consumption_locator": c_loc.to_dict(), "action_result_locator": self.res_loc.to_dict(), "verified_at_utc": "2026-12-01T12:00:04Z"})[1]
        return res_core

    def _put_incident_receipt(self, res_core: dict[str, Any]) -> None:
        rb_loc = self.w14.refs[ConsumerDeploymentReadback.SCHEMA]
        rcpt_core = {
            **{k: res_core[k] for k in ("migration_run_context_locator", "cutover_effect_proof_locator",
               "cutover_execution_result_locator", "cutover_execution_result_digest", "tripartite_cutover_digest",
               "effective_cutover_at_utc", "disqualifying_evidence_locators", "rollback_prestate_locator",
               "feature_flag_ack_locator", "rollback_drain_locator", "feature_flag_readback_locator",
               "final_flag_enabled", "write_plane_and_ibvi_ads_preserved",
               "effective_legacy_path_transition_at_utc", "completed_at_utc")},
            "incident_rollback_receipt_id": "inc-rb-rcpt-s16",
            "rollback_toggle_event_locator": res_core["toggle_event_locator"],
            "rollback_query_log_locator": self.w14.refs[RollbackQueryLog.SCHEMA].to_dict(),
            "incident_rollback_result_locator": self.res_loc.to_dict(),
            "incident_rollback_effect_proof_locator": self.inc_proof.to_dict(),
            "final_legacy_readback_locator": rb_loc.to_dict(),
            "final_legacy_readback_digest": rb_loc.content_digest,
            "gateway_id_set_digest": jcs_id_set_digest(("q1",)),
            "transition_probe_id_set_digest": jcs_id_set_digest(("qb",)),
            "legacy_id_set_digest": jcs_id_set_digest(("q2",)),
            "injected_id_set_digest": jcs_id_set_digest(("q1", "q2", "qb")),
            "completed_id_set_digest": jcs_id_set_digest(("q1", "q2", "qb")),
            "gateway_success_count": 200,
            "legacy_success_count": 400,
            "transition_probe_count": 1,
            "transition_duration_ms": 200,
            "missing_count": 0,
            "duplicate_count": 0,
            "disallowed_route_count": 0,
            "error_count": 0,
            "clock_attestation_locator": self.inc_clk_loc.to_dict(),
        }
        self.rcpt_doc, self.rcpt_loc = self._put(IncidentRollbackReceipt.SCHEMA, rcpt_core)


@pytest.fixture(scope="module")
def world() -> _S16World:
    return _S16World()


def test_stabilization_and_incident_rollback_closures_pin_all_s16_artifacts(world: _S16World) -> None:
    stab_closure = compute_retention_reachability_graph(
        (world.completion_loc,), store=world.store, parquet_codec=world.s13.codec,
    )
    inc_closure = compute_retention_reachability_graph(
        (world.rcpt_loc,), store=world.store, parquet_codec=world.s13.codec,
    )
    stab_refs = set(stab_closure.reachable_object_refs)
    inc_refs = set(inc_closure.reachable_object_refs)
    _expect(world.completion_loc.object_ref in stab_refs, "completion missing from stab closure")
    _expect(all(b.object_ref in stab_refs for b in world.buckets), "336 buckets missing from stab closure")
    _expect(world.w15.cutover_proof.object_ref in stab_refs, "cutover proof missing from stab closure")
    for loc in (world.rcpt_loc, world.inc_proof, world.res_loc, world.bad_bucket_loc, world.cut_loc, world.w15.cutover_proof):
        _expect(loc.object_ref in inc_refs, f"{loc.artifact_type} missing from incident rollback closure")

    unsigned_root, _ = build_retention_root(
        root_id="root:s16-incident-and-stabilization",
        cell_ref=world.w15.rw.cell_ref,
        migration_run_context_locator=world.run,
        target_artifact_locator=world.rcpt_loc,
        created_at_utc=_DONE_TS,
        store=world.store,
        parquet_codec=world.s13.codec,
        integrity=P1Integrity(world.w14.integrity["key_id"], world.key_reg),
    )
    signed_root, _ = _put_signed_model(world.store, unsigned_root, world.key_reg)
    verified = verify_retention_root(signed_root, store=world.store, parquet_codec=world.s13.codec)
    _expect(set(signed_root.pinned_object_refs) == set(verified.reachable_object_refs) | {world.key_reg.object_ref}, "root pin mismatch")
    dg = IbviAdsDelegationContract.from_dict(world.store.get_json_artifact(world.w14.refs[IbviAdsDelegationContract.SCHEMA]), require_signed=True)
    cond_ref = f"cell-object:{world.store.get_json_artifact(dg.host_conductor_git_provenance_locator)['file_content_sha256']}"
    _expect(cond_ref in inc_refs, "conductor raw bytes pinned in retention closure")
    broken_blobs = dict(world.store._blobs)
    broken_blobs.pop(cond_ref)
    broken_store = type(world.store)()
    broken_store._blobs.update(broken_blobs)
    with pytest.raises(ClosedValidationError, match="missing"):
        compute_retention_reachability_graph((world.rcpt_loc,), store=broken_store, parquet_codec=world.s13.codec)


def test_retention_fails_closed_on_dropped_pin_or_dangling_bucket(world: _S16World) -> None:
    unsigned_root, _ = build_retention_root(
        root_id="root:s16-stab",
        cell_ref=world.w15.rw.cell_ref,
        migration_run_context_locator=world.run,
        target_artifact_locator=world.completion_loc,
        created_at_utc="2026-12-15T10:20:00Z",
        store=world.store,
        parquet_codec=world.s13.codec,
        integrity=P1Integrity(world.w14.integrity["key_id"], world.key_reg),
    )
    victim = world.buckets[42].object_ref
    kept = tuple(r for r in unsigned_root.pinned_object_refs if r != victim)
    broken = dataclasses.replace(
        unsigned_root, pinned_object_refs=kept, pinned_object_set_digest=compute_object_ref_set_digest(kept, allow_empty=False),
    )
    with pytest.raises(ClosedValidationError):
        verify_retention_root(broken, store=world.store, parquet_codec=world.s13.codec)

    dangling_bucket = ArtifactLocator.for_canonical_bytes(StabilizationHourBucket.SCHEMA, canonicalize_jcs({"absent": 1}))
    bad_comp = {k: v for k, v in world.completion_doc.items() if k != "integrity"}
    bad_comp["bucket_locators"] = [dangling_bucket.to_dict(), *bad_comp["bucket_locators"][1:]]
    _, bad_comp_loc = _put_signed_envelope(world.store, StabilizationPeriodCompletionRecord.SCHEMA, bad_comp, world.key_reg)
    with pytest.raises(ClosedValidationError, match="missing object"):
        compute_retention_reachability_graph((bad_comp_loc,), store=world.store, parquet_codec=world.s13.codec)

    from smart_ads.contracts.incident_rollback import INCIDENT_ROLLBACK_DAG_SLOT
    from smart_ads.contracts.readiness_manifest import MANIFEST_PREREQUISITE_SLOTS
    manifest_slots = dict(MANIFEST_PREREQUISITE_SLOTS)
    _expect(len(manifest_slots) == 19, "19-slot pre-cutover manifest unchanged")
    _expect(INCIDENT_ROLLBACK_DAG_SLOT not in manifest_slots, "post-cutover incident slot excluded from manifest")
    _expect(not any(s in {c.SCHEMA for c in S16_P1_TYPES} for s in manifest_slots.values()), "S16 schemas excluded from manifest")


def test_r12_historical_pre_s16_root_coexists_with_conductor_pin_successor(world: _S16World) -> None:
    dg = IbviAdsDelegationContract.from_dict(world.store.get_json_artifact(world.w14.refs[IbviAdsDelegationContract.SCHEMA]), require_signed=True)
    cond_ref = f"cell-object:{world.store.get_json_artifact(dg.host_conductor_git_provenance_locator)['file_content_sha256']}"
    rb_loc = world.w14.refs[ConsumerDeploymentReadback.SCHEMA]
    hist_cl = retention_service._compute_reachability((rb_loc, world.run), store=world.store, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="none")
    _expect(cond_ref not in hist_cl.reachable_object_refs, "historical closure omits conductor blob")
    hist_root = RetentionRoot("root:pre-s16-hist", world.w15.rw.cell_ref, world.run, rb_loc, hist_cl.reachable_object_refs, _DONE_TS)
    hist_loc = world.store.put_json_artifact(RetentionRoot.SCHEMA, hist_root.to_dict())
    verify_retention_root(hist_root, store=world.store, parquet_codec=world.s13.codec)
    gen_head = RetentionRootSetHead("head:gen-coexist", world.w15.rw.cell_ref, 0, (), None, _DONE_TS, compute_root_locator_set_digest((), allow_empty=True))
    gen_loc = world.store.put_json_artifact(RetentionRootSetHead.SCHEMA, gen_head.to_dict())
    head0 = RetentionRootSetHead("head:hist-only", world.w15.rw.cell_ref, 1, (hist_loc,), gen_loc, _DONE_TS, compute_root_locator_set_digest((hist_loc,), allow_empty=False))
    head0_loc = world.store.put_json_artifact(RetentionRootSetHead.SCHEMA, head0.to_dict())
    RetentionRootSetService(world.store, head0_loc, parquet_codec=world.s13.codec)
    pinned0, _ = head_pinned_object_refs(head0, store=world.store, parquet_codec=world.s13.codec)
    _expect(cond_ref not in pinned0, "pre-S16 head verifies without conductor blob pin")
    curr_root, curr_loc = build_retention_root(root_id="root:s16-curr", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.completion_loc, created_at_utc="2026-12-15T10:20:00Z", store=world.store, parquet_codec=world.s13.codec)
    _expect(cond_ref in curr_root.pinned_object_refs, "new S16 root pins conductor blob")
    head1_roots = tuple(sorted((hist_loc, curr_loc), key=lambda loc: canonicalize_jcs(loc.to_dict())))
    head1 = RetentionRootSetHead("head:coexist", world.w15.rw.cell_ref, 2, head1_roots, head0_loc, "2026-12-15T10:21:00Z", compute_root_locator_set_digest(head1_roots, allow_empty=False))
    retention_service._verify_admission_roots_and_closures(b_head=head0, admitted_locs=(curr_loc,), run_loc=world.run, store=world.store, parquet_codec=world.s13.codec, require_signed=False)
    pinned1, _ = head_pinned_object_refs(head1, store=world.store, parquet_codec=world.s13.codec)
    _expect(cond_ref in pinned1, "historical and S16 successor roots coexist cleanly")
    with pytest.raises(ClosedValidationError, match="must pin current reachability closure"):
        retention_service._verify_admission_roots_and_closures(b_head=gen_head, admitted_locs=(hist_loc,), run_loc=world.run, store=world.store, parquet_codec=world.s13.codec, require_signed=False)


def test_r13_retention_admission_proof_replay_vs_mixed_or_incomplete_batch(world: _S16World) -> None:
    st = type(world.store)()
    st._blobs.update(world.store._blobs)
    ts = "2026-12-15T10:25:00Z"
    rb_loc = world.w14.refs[ConsumerDeploymentReadback.SCHEMA]
    hist_cl = retention_service._compute_reachability((rb_loc, world.run), store=st, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="none")
    r_hist = RetentionRoot("root:pre-s16-adm", world.w15.rw.cell_ref, world.run, rb_loc, hist_cl.reachable_object_refs, _DONE_TS)
    r_hist_loc = st.put_json_artifact(RetentionRoot.SCHEMA, r_hist.to_dict())
    r_curr, r_curr_loc = build_retention_root(root_id="root:curr-comp", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.completion_loc, created_at_utc=ts, store=st, parquet_codec=world.s13.codec)
    r_curr2, r_curr2_loc = build_retention_root(root_id="root:curr-rcpt", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.rcpt_loc, created_at_utc=ts, store=st, parquet_codec=world.s13.codec)
    gen = RetentionRootSetHead("head:r13-gen", world.w15.rw.cell_ref, 0, (), None, _DONE_TS, compute_root_locator_set_digest((), allow_empty=True))
    gen_loc = st.put_json_artifact(RetentionRootSetHead.SCHEMA, gen.to_dict())
    _, b_dig = head_pinned_object_refs(gen, store=st, parquet_codec=world.s13.codec)
    svc = RetentionRootSetService(st, gen_loc, parquet_codec=world.s13.codec, require_signed=False)
    bad_roots = tuple(sorted((r_hist_loc, r_curr2_loc), key=lambda loc: canonicalize_jcs(loc.to_dict())))
    bad_tgt = RetentionRootAdmissionTarget(world.run, world.w15.rw.cell_ref, gen_loc, 0, gen_loc.content_digest, bad_roots, r_curr2.pinned_object_refs, b_dig, b_dig, compute_root_locator_set_digest(bad_roots, allow_empty=False))
    bad_auth = st.put_json_artifact(AuthorizationReceipt.SCHEMA, AuthorizationReceipt("auth:bad-batch", world.run, "retention_root_admission", "retention_root_admission_effect_proof", bad_tgt, "sha256:" + "1" * 64, (), "principal:op", ts, "2026-12-16T00:00:00Z", "nonce-bad-batch").to_dict())
    with pytest.raises(ClosedValidationError, match="must pin current reachability closure"):
        svc.admit_roots(authorization_locator=bad_auth, reservation_id="resv:bb", reserved_at_utc=ts, cas_receipt_id="cas:bb", cas_linearization_id="lin:bb", committed_at_utc=ts, new_head_id="head:bb", execution_id="exec:bb", consumption_id="cons:bb", effect_proof_id="efp:bb", verified_at_utc=ts)
    prop = (r_hist_loc,)
    p_dig = compute_root_locator_set_digest(prop, allow_empty=False)
    after_h = RetentionRootSetHead("head:r13-aft", world.w15.rw.cell_ref, 1, prop, gen_loc, _DONE_TS, p_dig)
    after_loc = st.put_json_artifact(RetentionRootSetHead.SCHEMA, after_h.to_dict())
    _, a_dig = head_pinned_object_refs(after_h, store=st, parquet_codec=world.s13.codec)
    adm_objs = tuple(sorted({r_hist_loc.object_ref, *r_hist.pinned_object_refs}))
    tgt = RetentionRootAdmissionTarget(world.run, world.w15.rw.cell_ref, gen_loc, 0, gen_loc.content_digest, prop, adm_objs, b_dig, a_dig, p_dig)
    auth_loc = st.put_json_artifact(AuthorizationReceipt.SCHEMA, AuthorizationReceipt("auth:pre-s16", world.run, "retention_root_admission", "retention_root_admission_effect_proof", tgt, "sha256:" + "2" * 64, (), "principal:op", _DONE_TS, "2026-12-16T00:00:00Z", "nonce-pre-s16").to_dict())
    resv_loc = st.put_json_artifact(AuthorizationReservationRecord.SCHEMA, AuthorizationReservationRecord("resv:pre16", world.run, auth_loc, auth_loc.content_digest, "nonce-pre-s16", "retention_root_admission", "retention_root_admission_effect_proof", tgt, "consumed", None, _DONE_TS).to_dict())
    cas_proj = RetentionRootSetCasRequestProjection("admit_roots", 0, gen_loc.content_digest, prop, p_dig)
    cas_loc = st.put_json_artifact(RetentionRootSetCasReceipt.SCHEMA, RetentionRootSetCasReceipt("cas:pre16", world.w15.rw.cell_ref, "admit_roots", cas_proj, gen_loc, gen_loc.content_digest, 0, after_loc, after_loc.content_digest, 1, "committed", "lin:pre16", _DONE_TS).to_dict())
    res_loc = st.put_json_artifact(RetentionRootAdmissionResult.SCHEMA, RetentionRootAdmissionResult(world.run, world.w15.rw.cell_ref, cas_loc, cas_loc.content_digest, "lin:pre16", gen_loc, gen_loc.content_digest, after_loc, after_loc.content_digest, prop, adm_objs, "admitted", _DONE_TS).to_dict())
    ex_loc = st.put_json_artifact(ExecutionReceipt.SCHEMA, ExecutionReceipt("exec:pre16", world.run, auth_loc, resv_loc, "nonce-pre-s16", "retention_root_admission", "retention_root_admission_effect_proof", tgt, "succeeded", res_loc, _DONE_TS).to_dict())
    cn_loc = st.put_json_artifact(AuthorizationConsumptionRecord.SCHEMA, AuthorizationConsumptionRecord("cons:pre16", world.run, auth_loc, auth_loc.content_digest, resv_loc, ex_loc, "nonce-pre-s16", "retention_root_admission", "retention_root_admission_effect_proof", "consumed", _DONE_TS).to_dict())
    ef_loc = st.put_json_artifact(EffectProof.SCHEMA, EffectProof("efp:pre16", world.run, "retention_root_admission", "retention_root_admission_effect_proof", auth_loc, resv_loc, ex_loc, cn_loc, res_loc, _DONE_TS).to_dict())
    pre_proof = RetentionRootAdmissionProof(world.run, world.w15.rw.cell_ref, ef_loc, res_loc, cas_loc, gen_loc, after_loc, prop, adm_objs, b_dig, a_dig, _DONE_TS)
    _expect(retention_service.verify_retention_root_admission_proof(pre_proof, store=st, parquet_codec=world.s13.codec, require_signed=False) == pre_proof, "historical pre-S16 admission proof replays cleanly")


def test_r13_historical_proof_replays_without_conductor_blob(world: _S16World) -> None:
    st = type(world.store)()
    st._blobs.update(world.store._blobs)
    ts = "2026-12-15T10:25:00Z"
    gen = RetentionRootSetHead("head:r13-p5", world.w15.rw.cell_ref, 0, (), None, _DONE_TS, compute_root_locator_set_digest((), allow_empty=True))
    gen_loc = st.put_json_artifact(RetentionRootSetHead.SCHEMA, gen.to_dict())
    _, b_dig = head_pinned_object_refs(gen, store=st, parquet_codec=world.s13.codec)
    rb_loc = world.w14.refs[ConsumerDeploymentReadback.SCHEMA]
    h2_cl = retention_service._compute_reachability((rb_loc, world.run), store=st, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="none")
    r_h2 = RetentionRoot("root:pre-s16-rb", world.w15.rw.cell_ref, world.run, rb_loc, h2_cl.reachable_object_refs, _DONE_TS)
    r_h2_loc = st.put_json_artifact(RetentionRoot.SCHEMA, r_h2.to_dict())
    p2, objs2 = (r_h2_loc,), tuple(sorted({r_h2_loc.object_ref, *r_h2.pinned_object_refs}))
    p2_dig = compute_root_locator_set_digest(p2, allow_empty=False)
    aft2 = RetentionRootSetHead("head:r13-aft2", world.w15.rw.cell_ref, 1, p2, gen_loc, _DONE_TS, p2_dig)
    aft2_loc = st.put_json_artifact(RetentionRootSetHead.SCHEMA, aft2.to_dict())
    _, a2_dig = head_pinned_object_refs(aft2, store=st, parquet_codec=world.s13.codec)
    t2 = RetentionRootAdmissionTarget(world.run, world.w15.rw.cell_ref, gen_loc, 0, gen_loc.content_digest, p2, objs2, b_dig, a2_dig, p2_dig)
    au2 = st.put_json_artifact(AuthorizationReceipt.SCHEMA, AuthorizationReceipt("auth:p5", world.run, "retention_root_admission", "retention_root_admission_effect_proof", t2, "sha256:" + "3" * 64, (), "principal:op", _DONE_TS, "2026-12-16T00:00:00Z", "nonce-p5").to_dict())
    rs2 = st.put_json_artifact(AuthorizationReservationRecord.SCHEMA, AuthorizationReservationRecord("resv:p5", world.run, au2, au2.content_digest, "nonce-p5", "retention_root_admission", "retention_root_admission_effect_proof", t2, "consumed", None, _DONE_TS).to_dict())
    ca2 = st.put_json_artifact(RetentionRootSetCasReceipt.SCHEMA, RetentionRootSetCasReceipt("cas:p5", world.w15.rw.cell_ref, "admit_roots", RetentionRootSetCasRequestProjection("admit_roots", 0, gen_loc.content_digest, p2, p2_dig), gen_loc, gen_loc.content_digest, 0, aft2_loc, aft2_loc.content_digest, 1, "committed", "lin:p5", _DONE_TS).to_dict())
    ar2 = st.put_json_artifact(RetentionRootAdmissionResult.SCHEMA, RetentionRootAdmissionResult(world.run, world.w15.rw.cell_ref, ca2, ca2.content_digest, "lin:p5", gen_loc, gen_loc.content_digest, aft2_loc, aft2_loc.content_digest, p2, objs2, "admitted", _DONE_TS).to_dict())
    ex2 = st.put_json_artifact(ExecutionReceipt.SCHEMA, ExecutionReceipt("exec:p5", world.run, au2, rs2, "nonce-p5", "retention_root_admission", "retention_root_admission_effect_proof", t2, "succeeded", ar2, _DONE_TS).to_dict())
    cn2 = st.put_json_artifact(AuthorizationConsumptionRecord.SCHEMA, AuthorizationConsumptionRecord("cons:p5", world.run, au2, au2.content_digest, rs2, ex2, "nonce-p5", "retention_root_admission", "retention_root_admission_effect_proof", "consumed", _DONE_TS).to_dict())
    ef2 = st.put_json_artifact(EffectProof.SCHEMA, EffectProof("efp:p5", world.run, "retention_root_admission", "retention_root_admission_effect_proof", au2, rs2, ex2, cn2, ar2, _DONE_TS).to_dict())
    p5_proof = RetentionRootAdmissionProof(world.run, world.w15.rw.cell_ref, ef2, ar2, ca2, gen_loc, aft2_loc, p2, objs2, b_dig, a2_dig, _DONE_TS)
    dg = IbviAdsDelegationContract.from_dict(st.get_json_artifact(world.w14.refs[IbviAdsDelegationContract.SCHEMA]), require_signed=True)
    cond_ref = f"cell-object:{st.get_json_artifact(dg.host_conductor_git_provenance_locator)['file_content_sha256']}"
    st_nc = type(st)()
    st_nc._blobs.update({k: v for k, v in st._blobs.items() if k != cond_ref})
    _expect(retention_service.verify_retention_root_admission_proof(p5_proof, store=st_nc, parquet_codec=world.s13.codec, require_signed=False) == p5_proof, "historical proof replays without conductor blob")
    p5_loc = st_nc.put_json_artifact(RetentionRootAdmissionProof.SCHEMA, p5_proof.to_dict())
    cl_p5 = compute_retention_reachability_graph((p5_loc,), store=st_nc, parquet_codec=world.s13.codec)
    _expect(p5_loc.object_ref in cl_p5.reachable_object_refs and cond_ref not in cl_p5.reachable_object_refs, "proof closure preserves historical exemption")
    with pytest.raises(ClosedValidationError, match="missing"):
        compute_retention_reachability_graph((p5_loc, rb_loc), store=st_nc, parquet_codec=world.s13.codec)
    with pytest.raises(ClosedValidationError, match="must pin current reachability closure|missing"):
        RetentionRootSetService(st_nc, gen_loc, parquet_codec=world.s13.codec, require_signed=False).admit_roots(authorization_locator=au2, reservation_id="r:n", reserved_at_utc=ts, cas_receipt_id="c:n", cas_linearization_id="l:n", committed_at_utc=ts, new_head_id="h:n", execution_id="e:n", consumption_id="n:n", effect_proof_id="p:n", verified_at_utc=ts)


def test_r13_s15_manifest_closure_preserves_none_while_s16_requires_cas_blob(world: _S16World) -> None:
    dg = IbviAdsDelegationContract.from_dict(world.store.get_json_artifact(world.w14.refs[IbviAdsDelegationContract.SCHEMA]), require_signed=True)
    cond_ref = f"cell-object:{world.store.get_json_artifact(dg.host_conductor_git_provenance_locator)['file_content_sha256']}"
    st_nc = type(world.store)()
    st_nc._blobs.update({k: v for k, v in world.store._blobs.items() if k != cond_ref})
    rb_loc = world.w14.refs[ConsumerDeploymentReadback.SCHEMA]
    cl_none = retention_service._compute_reachability((rb_loc,), store=st_nc, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="none")
    _expect(cond_ref not in cl_none.reachable_object_refs, "none mode omits conductor blob")
    with pytest.raises(ClosedValidationError, match="missing"):
        retention_service._compute_reachability((rb_loc,), store=st_nc, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="require")

def test_r15_s16_roots_never_legacy(world: _S16World) -> None:
    st = type(world.store)()
    st._blobs.update(world.store._blobs)
    for tgt, tag in ((world.rcpt_loc, "rcpt"), (world.completion_loc, "comp")):
        ncl = retention_service._compute_reachability((tgt, world.run), store=st, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="none")
        bad_r = RetentionRoot(f"root:s16-no-cond-{tag}", world.w15.rw.cell_ref, world.run, tgt, ncl.reachable_object_refs, _DONE_TS)
        pr = (st.put_json_artifact(RetentionRoot.SCHEMA, bad_r.to_dict()),)
        with pytest.raises(ClosedValidationError, match="mismatch"): verify_retention_root(bad_r, store=st, parquet_codec=world.s13.codec)
        gen_l = st.put_json_artifact(RetentionRootSetHead.SCHEMA, RetentionRootSetHead(f"head:g-{tag}", world.w15.rw.cell_ref, 0, (), None, _DONE_TS, compute_root_locator_set_digest((), allow_empty=True)).to_dict())
        aft_l = st.put_json_artifact(RetentionRootSetHead.SCHEMA, RetentionRootSetHead(f"head:a-{tag}", world.w15.rw.cell_ref, 1, pr, gen_l, _DONE_TS, compute_root_locator_set_digest(pr, allow_empty=False)).to_dict())
        with pytest.raises(ClosedValidationError, match="mismatch"): head_pinned_object_refs(RetentionRootSetHead.from_dict(st.get_json_artifact(aft_l), require_signed=False), store=st, parquet_codec=world.s13.codec)
        t_o = RetentionRootAdmissionTarget(world.run, world.w15.rw.cell_ref, gen_l, 0, gen_l.content_digest, pr, bad_r.pinned_object_refs, "sha256:" + "0" * 64, "sha256:" + "0" * 64, compute_root_locator_set_digest(pr, allow_empty=False))
        au = st.put_json_artifact(AuthorizationReceipt.SCHEMA, AuthorizationReceipt(f"au:{tag}", world.run, "retention_root_admission", "retention_root_admission_effect_proof", t_o, "sha256:" + "1" * 64, (), "principal:op", _DONE_TS, "2026-12-16T00:00:00Z", f"n-{tag}").to_dict())
        rv = st.put_json_artifact(AuthorizationReservationRecord.SCHEMA, AuthorizationReservationRecord(f"rv:{tag}", world.run, au, au.content_digest, f"n-{tag}", "retention_root_admission", "retention_root_admission_effect_proof", t_o, "consumed", None, _DONE_TS).to_dict())
        ca = st.put_json_artifact(RetentionRootSetCasReceipt.SCHEMA, RetentionRootSetCasReceipt(f"ca:{tag}", world.w15.rw.cell_ref, "admit_roots", RetentionRootSetCasRequestProjection("admit_roots", 0, gen_l.content_digest, pr, compute_root_locator_set_digest(pr, allow_empty=False)), gen_l, gen_l.content_digest, 0, aft_l, aft_l.content_digest, 1, "committed", f"l-{tag}", _DONE_TS).to_dict())
        ar = st.put_json_artifact(RetentionRootAdmissionResult.SCHEMA, RetentionRootAdmissionResult(world.run, world.w15.rw.cell_ref, ca, ca.content_digest, f"l-{tag}", gen_l, gen_l.content_digest, aft_l, aft_l.content_digest, pr, bad_r.pinned_object_refs, "admitted", _DONE_TS).to_dict())
        ex = st.put_json_artifact(ExecutionReceipt.SCHEMA, ExecutionReceipt(f"ex:{tag}", world.run, au, rv, f"n-{tag}", "retention_root_admission", "retention_root_admission_effect_proof", t_o, "succeeded", ar, _DONE_TS).to_dict())
        cn = st.put_json_artifact(AuthorizationConsumptionRecord.SCHEMA, AuthorizationConsumptionRecord(f"cn:{tag}", world.run, au, au.content_digest, rv, ex, f"n-{tag}", "retention_root_admission", "retention_root_admission_effect_proof", "consumed", _DONE_TS).to_dict())
        ef = st.put_json_artifact(EffectProof.SCHEMA, EffectProof(f"ef:{tag}", world.run, "retention_root_admission", "retention_root_admission_effect_proof", au, rv, ex, cn, ar, _DONE_TS).to_dict())
        _, bdig = head_pinned_object_refs(RetentionRootSetHead.from_dict(st.get_json_artifact(gen_l), require_signed=False), store=st, parquet_codec=world.s13.codec)
        with pytest.raises(ClosedValidationError, match="closure policy|mismatch|missing"): retention_service.verify_retention_root_admission_proof(RetentionRootAdmissionProof(world.run, world.w15.rw.cell_ref, ef, ar, ca, gen_l, aft_l, pr, bad_r.pinned_object_refs, bdig, bdig, _DONE_TS), store=st, parquet_codec=world.s13.codec, require_signed=False)

def test_r15_mixed_roots_compute_graph_matches_head_and_service(world: _S16World) -> None:
    dg_loc = world.w14.refs[IbviAdsDelegationContract.SCHEMA]
    dg = IbviAdsDelegationContract.from_dict(world.store.get_json_artifact(dg_loc), require_signed=True)
    cond_b_ref = f"cell-object:{world.store.get_json_artifact(dg.host_conductor_git_provenance_locator)['file_content_sha256']}"
    st, ts = type(world.store)(), "2026-12-15T10:25:00Z"
    st._blobs.update(world.store._blobs)
    leg_sha = "sha256:" + __import__("hashlib").sha256(b"# deleted legacy conductor\n").hexdigest()
    cond_a = f"cell-object:{leg_sha}"
    _, leg_prov = _put_signed_envelope(st, "smart_ads/git_artifact_provenance/v1", {**{k: v for k, v in st.get_json_artifact(dg.host_conductor_git_provenance_locator).items() if k != "integrity"}, "file_content_sha256": leg_sha}, world.key_reg)
    _, dg_leg = _put_signed_envelope(st, IbviAdsDelegationContract.SCHEMA, {**{k: v for k, v in st.get_json_artifact(dg_loc).items() if k != "integrity"}, "host_conductor_git_provenance_locator": leg_prov.to_dict()}, world.key_reg)
    _, ff_leg = _put_signed_envelope(st, ConsumerFeatureFlagContract.SCHEMA, {**{k: v for k, v in st.get_json_artifact(world.w14.refs[ConsumerFeatureFlagContract.SCHEMA]).items() if k != "integrity"}, "ibvi_ads_delegation_contract_locator": dg_leg.to_dict()}, world.key_reg)
    _, rb_leg = _put_signed_envelope(st, ConsumerDeploymentReadback.SCHEMA, __import__("dataclasses").replace(ConsumerDeploymentReadback.from_dict(st.get_json_artifact(world.w14.refs[ConsumerDeploymentReadback.SCHEMA]), require_signed=True), feature_flag_contract_locator=ff_leg, feature_flag_contract_digest=ff_leg.content_digest, ibvi_ads_delegation_contract_locator=dg_leg, ibvi_ads_delegation_contract_digest=dg_leg.content_digest, capture_replay_digest="", integrity=None).to_dict(), world.key_reg)
    leg_cl = retention_service._compute_reachability((rb_leg, world.run), store=st, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="none")
    leg_loc = st.put_json_artifact(RetentionRoot.SCHEMA, RetentionRoot("root:leg-mix", world.w15.rw.cell_ref, world.run, rb_leg, leg_cl.reachable_object_refs, _DONE_TS).to_dict())
    _, s16_b_loc = build_retention_root(root_id="root:s16-mix", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.buckets[0], created_at_utc=ts, store=st, parquet_codec=world.s13.codec)
    mix_roots = tuple(sorted((leg_loc, s16_b_loc), key=lambda l: canonicalize_jcs(l.to_dict())))
    mix_cl = compute_retention_reachability_graph(mix_roots, store=st, parquet_codec=world.s13.codec)
    gen_h = st.put_json_artifact(RetentionRootSetHead.SCHEMA, RetentionRootSetHead("head:mix-0", world.w15.rw.cell_ref, 0, (), None, ts, compute_root_locator_set_digest((), allow_empty=True)).to_dict())
    mix_head = RetentionRootSetHead("head:mix", world.w15.rw.cell_ref, 1, mix_roots, gen_h, ts, compute_root_locator_set_digest(mix_roots, allow_empty=False))
    hp_refs, hp_dig = head_pinned_object_refs(mix_head, store=st, parquet_codec=world.s13.codec)
    _expect(frozenset(mix_cl.reachable_object_refs) == hp_refs and mix_cl.reachability_graph_digest == hp_dig and cond_b_ref in hp_refs and cond_a not in hp_refs, "mixed compute_retention_reachability_graph matches head_pinned_object_refs")

def test_r20_s16_retention_pins_seam_blob_and_preserves_legacy_replay(world: _S16World) -> None:
    seam_ref, st_ns = world.s13.seam_info["seam_blob_ref"], type(world.store)()
    st_ns._blobs.update({k: v for k, v in world.store._blobs.items() if k != seam_ref})
    for tgt, tag in ((world.completion_loc, "comp"), (world.rcpt_loc, "rcpt")):
        root_ok, _ = build_retention_root(root_id=f"root:seam-{tag}", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=tgt, created_at_utc="2026-12-15T10:25:00Z", store=world.store, parquet_codec=world.s13.codec)
        _expect(seam_ref in root_ok.pinned_object_refs, f"{tag} retention root must pin {seam_ref}")
        with pytest.raises(ClosedValidationError, match="missing"): build_retention_root(root_id=f"root:ns-{tag}", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=tgt, created_at_utc="2026-12-15T10:25:00Z", store=st_ns, parquet_codec=world.s13.codec)
    rb_loc = world.w14.refs[ConsumerDeploymentReadback.SCHEMA]
    hist_cl = retention_service._compute_reachability((rb_loc, world.run), store=st_ns, parquet_codec=world.s13.codec, require_signed=False, conductor_blob_mode="none")
    hist_root = RetentionRoot("root:pre-s16-seam", world.w15.rw.cell_ref, world.run, rb_loc, hist_cl.reachable_object_refs, _DONE_TS)
    _expect(verify_retention_root(hist_root, store=st_ns, parquet_codec=world.s13.codec) is not None, "legacy pre-S16 replay without seam blob")
    hist_root_loc = st_ns.put_json_artifact(RetentionRoot.SCHEMA, hist_root.to_dict())
    gen_h_loc = st_ns.put_json_artifact(RetentionRootSetHead.SCHEMA, RetentionRootSetHead("head:r23-g0", world.w15.rw.cell_ref, 0, (), None, _DONE_TS, compute_root_locator_set_digest((), allow_empty=True)).to_dict())
    hist_head_loc = st_ns.put_json_artifact(RetentionRootSetHead.SCHEMA, RetentionRootSetHead("head:r23-hist", world.w15.rw.cell_ref, 1, (hist_root_loc,), gen_h_loc, _DONE_TS, compute_root_locator_set_digest((hist_root_loc,), allow_empty=False)).to_dict())
    for targets in ((hist_head_loc,), (hist_root_loc, world.run)):
        cl_h = compute_retention_reachability_graph(targets, store=st_ns, parquet_codec=world.s13.codec)
        _expect(seam_ref not in cl_h.reachable_object_refs and hist_root_loc.object_ref in cl_h.reachable_object_refs, "historical root/head preserves legacy reachability")
    with pytest.raises(ClosedValidationError, match="missing"): compute_retention_reachability_graph((hist_root_loc, world.completion_loc), store=st_ns, parquet_codec=world.s13.codec)

def test_r21_retention_head_closure_and_rejects_unprofiled_checkpoint(world: _S16World) -> None:
    st = type(world.store)(); st._blobs.update(world.store._blobs)
    comp = st.get_json_artifact(world.completion_loc)
    clk_loc = ArtifactLocator.from_dict(comp["clock_attestation_locator"], expected_type=ClockAttestation.SCHEMA)
    cp_doc = {"$schema": "smart_ads/incident_event_stream_checkpoint/v1", "checkpoint_id": "cp:r21-1", "migration_run_context_locator": world.run.to_dict()}
    cp_loc = st.put_json_artifact("smart_ads/incident_event_stream_checkpoint/v1", cp_doc)
    with pytest.raises(ClosedValidationError, match="unknown or unprofiled standalone schema"): compute_retention_reachability_graph((cp_loc,), store=st, parquet_codec=world.s13.codec)
    r_comp, r_comp_loc = build_retention_root(root_id="root:r21-comp", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.completion_loc, created_at_utc="2026-12-16T00:00:00Z", store=st, parquet_codec=world.s13.codec)
    _, r_res_loc = build_retention_root(root_id="root:r21-res", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.res_loc, created_at_utc="2026-12-16T00:00:00Z", store=st, parquet_codec=world.s13.codec)
    _, r_ep_loc = build_retention_root(root_id="root:r21-ep", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.inc_proof, created_at_utc="2026-12-16T00:00:00Z", store=st, parquet_codec=world.s13.codec)
    _expect(world.completion_loc.object_ref in r_comp.pinned_object_refs and clk_loc.object_ref in r_comp.pinned_object_refs, "completion root pins completion & clock")
    with pytest.raises(ClosedValidationError, match="requires its retained EffectProof"): retention_service._verify_incident_checkpoint_retained_proofs(st, (world.res_loc,), label="r22")
    rcpt_doc = {k: v for k, v in st.get_json_artifact(world.rcpt_loc).items() if k != "integrity"}
    _, bad_rcpt_loc = _put_signed_envelope(st, "smart_ads/incident_rollback_receipt/v1", {**rcpt_doc, "incident_rollback_effect_proof_locator": comp["cutover_effect_proof_locator"]}, world.key_reg)
    with pytest.raises(ClosedValidationError, match="effect proof mismatch"): retention_service._verify_incident_checkpoint_retained_proofs(st, tuple(sorted((world.res_loc, bad_rcpt_loc), key=lambda l: canonicalize_jcs(l.to_dict()))), label="r23")
    roots = tuple(sorted((r_comp_loc, r_res_loc, r_ep_loc), key=lambda l: canonicalize_jcs(l.to_dict())))
    _, gen_h_loc = _put_signed_model(st, RetentionRootSetHead("head:r22-g", world.w15.rw.cell_ref, 0, (), None, "2026-12-16T00:00:00Z", compute_root_locator_set_digest((), allow_empty=True)), world.key_reg)
    _, head_loc = _put_signed_model(st, RetentionRootSetHead("head:r22-h", world.w15.rw.cell_ref, 1, roots, gen_h_loc, "2026-12-16T00:00:00Z", compute_root_locator_set_digest(roots, allow_empty=False)), world.key_reg)
    cl_pair = compute_retention_reachability_graph((head_loc,), store=st, parquet_codec=world.s13.codec)
    _expect(world.inc_proof.object_ref in cl_pair.reachable_object_refs and world.res_loc.object_ref in cl_pair.reachable_object_refs and world.completion_loc.object_ref in cl_pair.reachable_object_refs, "head closure pins completion, proof & result")

def test_r28_incident_effect_proof_rejects_mismatched_result_run_or_subject(world: _S16World) -> None:
    st = type(world.store)(); st._blobs.update(world.store._blobs)
    prf = {k: v for k, v in st.get_json_artifact(world.inc_proof).items() if k != "integrity"}
    ed = {k: v for k, v in st.get_json_artifact(ArtifactLocator.from_dict(prf["execution_locator"])).items() if k != "integrity"}
    cd = {k: v for k, v in st.get_json_artifact(ArtifactLocator.from_dict(prf["consumption_locator"])).items() if k != "integrity"}
    res_d = {k: v for k, v in st.get_json_artifact(world.res_loc).items() if k != "integrity"}
    _, bad_res = _put_signed_envelope(st, IncidentRollbackResult.SCHEMA, {**res_d, "flag_key": res_d["flag_key"] + "-r28"}, world.key_reg)
    _, bad_ed = _put_signed_envelope(st, ExecutionReceipt.SCHEMA, {**ed, "action_result_locator": bad_res.to_dict()}, world.key_reg)
    _, bad_cd = _put_signed_envelope(st, AuthorizationConsumptionRecord.SCHEMA, {**cd, "execution_locator": bad_ed.to_dict()}, world.key_reg)
    _, bad_prf = _put_signed_envelope(st, EffectProof.SCHEMA, {**prf, "execution_locator": bad_ed.to_dict(), "consumption_locator": bad_cd.to_dict(), "action_result_locator": bad_res.to_dict()}, world.key_reg)
    with pytest.raises(ClosedValidationError, match="does not match incident_rollback_result"): compute_retention_reachability_graph((bad_prf,), store=st, parquet_codec=world.s13.codec)
    eq_c = {k: v for k, v in st.get_json_artifact(ArtifactLocator.from_dict(res_d["clock_attestation_locator"])).items() if k != "integrity"}
    eq_ts = ed["executed_at_utc"].removesuffix("Z") + ".000000Z" if "." not in ed["executed_at_utc"] else ed["executed_at_utc"]
    _, eq_cl = _put_signed_envelope(st, ClockAttestation.SCHEMA, {**eq_c, "now_utc": eq_ts}, world.key_reg)
    _, late_res = _put_signed_envelope(st, IncidentRollbackResult.SCHEMA, {**res_d, "completed_at_utc": eq_ts, "clock_attestation_locator": eq_cl.to_dict()}, world.key_reg)
    _, late_ed = _put_signed_envelope(st, ExecutionReceipt.SCHEMA, {**ed, "action_result_locator": late_res.to_dict()}, world.key_reg)
    _, late_cd = _put_signed_envelope(st, AuthorizationConsumptionRecord.SCHEMA, {**cd, "execution_locator": late_ed.to_dict()}, world.key_reg)
    _, late_prf = _put_signed_envelope(st, EffectProof.SCHEMA, {**prf, "execution_locator": late_ed.to_dict(), "consumption_locator": late_cd.to_dict(), "action_result_locator": late_res.to_dict()}, world.key_reg)
    with pytest.raises(ClosedValidationError, match="outside clock interval or >= executed_at_utc"): compute_retention_reachability_graph((late_prf,), store=st, parquet_codec=world.s13.codec)
    from datetime import datetime, timedelta, timezone
    ex_dt = datetime.fromisoformat(eq_ts.replace("Z", "+00:00"))
    iso_u = lambda ms: (ex_dt + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _, c_unc = _put_signed_envelope(st, ClockAttestation.SCHEMA, {**eq_c, "now_utc": eq_ts, "uncertainty_ms": 500, "issued_at_utc": (ex_dt - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"), "valid_until_utc": (ex_dt + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")}, world.key_reg)
    for c_ts, e_ts in ((iso_u(-100), iso_u(450)), (iso_u(-600), iso_u(800))):
        _, r_i = _put_signed_envelope(st, IncidentRollbackResult.SCHEMA, {**res_d, "completed_at_utc": c_ts, "clock_attestation_locator": c_unc.to_dict()}, world.key_reg)
        _, e_i = _put_signed_envelope(st, ExecutionReceipt.SCHEMA, {**ed, "action_result_locator": r_i.to_dict(), "executed_at_utc": e_ts}, world.key_reg)
        _, c_i = _put_signed_envelope(st, AuthorizationConsumptionRecord.SCHEMA, {**cd, "execution_locator": e_i.to_dict(), "consumed_at_utc": iso_u(900)}, world.key_reg)
        _, p_i = _put_signed_envelope(st, EffectProof.SCHEMA, {**prf, "execution_locator": e_i.to_dict(), "consumption_locator": c_i.to_dict(), "action_result_locator": r_i.to_dict(), "verified_at_utc": iso_u(950)}, world.key_reg)
        with pytest.raises(ClosedValidationError, match="outside clock interval or >= executed_at_utc"): compute_retention_reachability_graph((p_i,), store=st, parquet_codec=world.s13.codec)
def test_r30_staged_cas_commit_does_not_persist_uncommitted_head(world: _S16World) -> None:
    st = type(world.store)(); st._blobs.update(world.store._blobs)
    _, g0 = _put_signed_model(st, RetentionRootSetHead("head:r30-g", world.w15.rw.cell_ref, 0, (), None, _DONE_TS, compute_root_locator_set_digest((), allow_empty=True)), world.key_reg)
    fail_st = type("_FailCasPut", (type(st),), {"put_json_artifact": lambda s, sc, pl: (_ for _ in ()).throw(ClosedValidationError("injected cas fail")) if sc == RetentionRootSetCasReceipt.SCHEMA else type(st).put_json_artifact(s, sc, pl)})(); fail_st._blobs = st._blobs; svc = RetentionRootSetService(fail_st, g0, parquet_codec=world.s13.codec)
    _, r_c_loc = build_retention_root(root_id="root:r30-f", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.completion_loc, created_at_utc=_DONE_TS, store=st, parquet_codec=world.s13.codec)
    b_dig = head_pinned_object_refs(RetentionRootSetHead.from_dict(st.get_json_artifact(g0)), store=st, parquet_codec=world.s13.codec)[1]
    a_cl = compute_retention_reachability_graph((r_c_loc,), store=st, parquet_codec=world.s13.codec)
    subj = RetentionRootAdmissionTarget(world.run, world.w15.rw.cell_ref, g0, 0, g0.content_digest, (r_c_loc,), a_cl.reachable_object_refs, b_dig, a_cl.reachability_graph_digest, compute_root_locator_set_digest((r_c_loc,), allow_empty=False)).to_dict()
    _, a_l = _put_signed_envelope(st, AuthorizationReceipt.SCHEMA, {"migration_run_context_locator": world.run.to_dict(), "action": "retention_root_admission", "dag_slot": "retention_root_admission_effect_proof", "authorization_id": "auth:r30", "subject": subj, "parameters_digest": "sha256:" + "d" * 64, "predecessor_locators": [p.to_dict() for p in sorted((g0, r_c_loc, world.run), key=lambda x: canonicalize_jcs(x.to_dict()))], "approving_principal_ref": "principal:r30", "single_use_nonce": "nonce-r30-f", "issued_at_utc": _DONE_TS, "valid_until_utc": "2026-12-16T01:00:00Z"}, world.key_reg)
    with pytest.raises(ClosedValidationError, match="injected cas fail"):
        svc.admit_roots(authorization_locator=a_l, reservation_id="resv:r30", reserved_at_utc=_DONE_TS, cas_receipt_id="cas:r30", cas_linearization_id="lin:r30", committed_at_utc=_DONE_TS, new_head_id="head:r30-fail", execution_id="exec:r30", consumption_id="cons:r30", effect_proof_id="efp:r30", verified_at_utc=_DONE_TS)
    _expect(not any(b'"head:r30-fail"' in v for v in st._blobs.values()), "failed CAS commit must not leak new_head into store")
def test_r31_staged_sig_policy_and_cas_time_binding(world: _S16World) -> None:
    st = type(world.store)(); st._blobs.update(world.store._blobs)
    _, g0 = _put_signed_model(st, RetentionRootSetHead("head:r31-g", world.w15.rw.cell_ref, 0, (), None, _TRANSITION_TS, compute_root_locator_set_digest((), allow_empty=True)), world.key_reg)
    _, r_loc = build_retention_root(root_id="root:r31-c", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=world.completion_loc, created_at_utc=_TRANSITION_TS, store=st, parquet_codec=world.s13.codec)
    b_dig, a_cl = head_pinned_object_refs(RetentionRootSetHead.from_dict(st.get_json_artifact(g0)), store=st, parquet_codec=world.s13.codec)[1], compute_retention_reachability_graph((r_loc,), store=st, parquet_codec=world.s13.codec)
    subj = RetentionRootAdmissionTarget(world.run, world.w15.rw.cell_ref, g0, 0, g0.content_digest, (r_loc,), a_cl.reachable_object_refs, b_dig, a_cl.reachability_graph_digest, compute_root_locator_set_digest((r_loc,), allow_empty=False)).to_dict()
    mk_a = lambda n: _put_signed_envelope(st, AuthorizationReceipt.SCHEMA, {"migration_run_context_locator": world.run.to_dict(), "action": "retention_root_admission", "dag_slot": "retention_root_admission_effect_proof", "authorization_id": f"auth:{n}", "subject": subj, "parameters_digest": "sha256:" + "d" * 64, "predecessor_locators": [p.to_dict() for p in sorted((g0, r_loc, world.run), key=lambda x: canonicalize_jcs(x.to_dict()))], "approving_principal_ref": "principal:r31", "single_use_nonce": n, "issued_at_utc": _TRANSITION_TS, "valid_until_utc": "2026-12-16T01:00:00Z"}, world.key_reg)[1]
    sig_st = type("_BadStgSig", (type(st),), {"_verify_if_needed": lambda s, loc, doc: (_ for _ in ()).throw(ClosedValidationError("bad staged sig")) if loc.artifact_type == RetentionRootAdmissionProof.SCHEMA else None})(); sig_st._blobs = st._blobs
    with pytest.raises(ClosedValidationError, match="bad staged sig"):
        RetentionRootSetService(sig_st, g0, parquet_codec=world.s13.codec).admit_roots(authorization_locator=mk_a("nonce-r31-s"), reservation_id="resv:r31s", reserved_at_utc=_TRANSITION_TS, cas_receipt_id="cas:r31s", cas_linearization_id="lin:r31s", committed_at_utc=_DONE_TS, new_head_id="head:r31-bad", execution_id="exec:r31s", consumption_id="cons:r31s", effect_proof_id="efp:r31s", verified_at_utc=_DONE_TS)
    _expect(not any(b'"head:r31-bad"' in v for v in st._blobs.values()), "rejected staged signature must not persist")
    pf, _ = RetentionRootSetService(st, g0, parquet_codec=world.s13.codec).admit_roots(authorization_locator=mk_a("nonce-r31-t"), reservation_id="resv:r31t", reserved_at_utc=_TRANSITION_TS, cas_receipt_id="cas:r31t", cas_linearization_id="lin:r31t", committed_at_utc=_DONE_TS, new_head_id="head:r31-ok", execution_id="exec:r31t", consumption_id="cons:r31t", effect_proof_id="efp:r31t", verified_at_utc=_DONE_TS)
    cas_d = {k: v for k, v in st.get_json_artifact(pf.cas_receipt_locator).items() if k != "integrity"}
    _, bad_cas = _put_signed_envelope(st, RetentionRootSetCasReceipt.SCHEMA, {**cas_d, "committed_at_utc": "2026-12-01T12:00:00.500000Z"}, world.key_reg)
    res_d, lin = {k: v for k, v in st.get_json_artifact(pf.admission_result_locator).items() if k != "integrity"}, cas_d["cas_linearization_id"]
    _, bad_res = _put_signed_envelope(st, RetentionRootAdmissionResult.SCHEMA, {**res_d, "cas_receipt_locator": bad_cas.to_dict(), "cas_receipt_digest": bad_cas.content_digest, "cas_linearization_id": lin}, world.key_reg)
    ef_d = {k: v for k, v in st.get_json_artifact(pf.effect_proof_locator).items() if k != "integrity"}
    ex_d = {k: v for k, v in st.get_json_artifact(ArtifactLocator.from_dict(ef_d["execution_locator"])).items() if k != "integrity"}
    cn_d = {k: v for k, v in st.get_json_artifact(ArtifactLocator.from_dict(ef_d["consumption_locator"])).items() if k != "integrity"}
    _, bad_ex = _put_signed_envelope(st, ExecutionReceipt.SCHEMA, {**ex_d, "action_result_locator": bad_res.to_dict()}, world.key_reg)
    _, bad_cn = _put_signed_envelope(st, AuthorizationConsumptionRecord.SCHEMA, {**cn_d, "execution_locator": bad_ex.to_dict()}, world.key_reg)
    _, bad_ef = _put_signed_envelope(st, EffectProof.SCHEMA, {**ef_d, "execution_locator": bad_ex.to_dict(), "consumption_locator": bad_cn.to_dict(), "action_result_locator": bad_res.to_dict()}, world.key_reg)
    bad_pf, _ = _put_signed_model(st, dataclasses.replace(pf, effect_proof_locator=bad_ef, admission_result_locator=bad_res, cas_receipt_locator=bad_cas, integrity=None), world.key_reg)
    with pytest.raises(ClosedValidationError, match="chronology"): retention_service.verify_retention_root_admission_proof(bad_pf, store=st, parquet_codec=world.s13.codec)
