"""Subproject 17 retention closure: typed parsers, 168-hour retirement, effect checks & completion reachability."""
from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from smart_ads.application import retention_effect_checks, retention_schema_registry, retention_service
from smart_ads.application.retention_service import build_retention_root, compute_retention_reachability_graph, verify_retention_root
from smart_ads.contracts import (
    ArtifactLocator, AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    ClosedValidationError, DeploymentConfigExecutionResult, EffectProof, ExecutionReceipt, IbviAdsDelegationContract,
    LegacyDeploymentReadback, LegacyDeploymentStateSnapshot, LegacyReadEndpointInventory,
    LegacySurfaceEnumerationContract, MigrationCompletionRecord, P1Integrity, PRESERVED_WRITE_CLASSES,
    RETIREMENT_BUCKET_COUNT, RetentionRoot, RetentionRootSetHead, RetirementExecutionResult, RetirementHourBucket,
    RetirementTarget, RetirementVerificationRecord, canonicalize_jcs, compute_deployment_source_set_digest,
    compute_legacy_read_write_disjointness_digest, compute_legacy_static_source_set_digest,
    compute_object_ref_set_digest, compute_preserved_write_id_set_digest, compute_retired_read_id_set_digest,
    compute_retirement_bucket_window, compute_retirement_coverage_end_utc, compute_root_locator_set_digest,
    p1_content_digest, validate_retirement_target_subject,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract import test_s17_contracts as _s17c
from tests.contract._s16_instances import _expect, expect_line_budgets, expect_no_asserts
from tests.unit.test_retention_graph_and_cas import _put_signed_envelope, _put_signed_model
from tests.unit.test_s16_retention_closure import _S16World

_T_AUTH_ISSUED = "2026-12-15T10:59:00Z"
_T_AUTH_VALID = "2026-12-15T11:30:00Z"
_T_RESV = "2026-12-15T11:00:00Z"
_T_EFF = "2026-12-15T11:15:30.000000Z"
_T_DONE = "2026-12-15T11:15:31.000000Z"
_T_EXEC = "2026-12-15T11:15:32Z"
_T_CONS = "2026-12-15T11:15:33Z"
_T_VER = "2026-12-15T11:15:34Z"
_RETIRED_IDS = _s17c._RETIRED_IDS
_S17_P1_TYPES: tuple[type[Any], ...] = (
    LegacyDeploymentStateSnapshot, LegacySurfaceEnumerationContract, LegacyDeploymentReadback,
    LegacyReadEndpointInventory, RetirementExecutionResult, RetirementHourBucket,
    RetirementVerificationRecord, MigrationCompletionRecord,
)


class _S17World:
    """Extends signed S16 world with full S17 legacy surface, retirement effect, 168 buckets & completion."""

    def __init__(self) -> None:
        self.w16 = _S16World()
        self.w15, self.w14, self.s13 = self.w16.w15, self.w16.w14, self.w16.s13
        self.store, self.run, self.key_reg = self.w16.store, self.w16.run, self.w16.key_reg
        self.ret_clk = _put_signed_model(self.store, ClockAttestation("clock:att-s17-ret", _T_DONE, 250, "2026-12-15T11:15:20Z", "2026-12-15T11:16:00Z", 120), self.key_reg)[1]
        self.end_ts = compute_retirement_coverage_end_utc(_T_EFF)
        self.ver_clk = _put_signed_model(self.store, ClockAttestation("clock:att-s17-ver", self.end_ts, 250, "2026-12-22T11:15:20Z", "2026-12-22T11:16:20Z", 120), self.key_reg)[1]
        self._put_surface_and_inventory()
        self._put_stab_head()
        self._put_retirement_effect()
        self.buckets = [self._put_bucket(i) for i in range(RETIREMENT_BUCKET_COUNT)]
        self._put_verification_and_completion()

    def _put(self, schema: str, core: dict[str, Any]) -> tuple[dict[str, Any], ArtifactLocator]:
        return _put_signed_envelope(self.store, schema, core, self.key_reg)

    def _put_surface_and_inventory(self) -> None:
        dg = IbviAdsDelegationContract.from_dict(self.store.get_json_artifact(self.w14.refs[IbviAdsDelegationContract.SCHEMA]), require_signed=True)
        self.git_loc = dg.host_conductor_git_provenance_locator
        _, self.enum_loc = self._put(LegacySurfaceEnumerationContract.SCHEMA, _s17c._enum_core())
        root_locs = sorted(
            [self.w14.refs[k] for k in self.w14.refs if k in {IbviAdsDelegationContract.SCHEMA, "smart_ads/consumer_feature_flag_contract/v1"}]
            + [self.s13.seam_info["c_loc"], self.git_loc, self.w15.refs[DeploymentConfigExecutionResult.SCHEMA]],
            key=lambda l: canonicalize_jcs(l.to_dict()),
        )
        snap_core = {**_s17c._snapshot_core(), "migration_run_context_locator": self.run.to_dict(), "clock_attestation_locator": self.ret_clk.to_dict(), "configured_source_root_locators": [l.to_dict() for l in root_locs]}
        _, self.snap_loc = self._put(LegacyDeploymentStateSnapshot.SCHEMA, snap_core)
        sources = sorted([*root_locs, self.snap_loc], key=lambda l: canonicalize_jcs(l.to_dict()))
        src_dicts = [l.to_dict() for l in sources]
        self.rb_core = {
            **_s17c._readback_core(), "migration_run_context_locator": self.run.to_dict(),
            "legacy_seam_release_locator": self.s13.seam_info["r_loc"].to_dict(), "legacy_seam_release_digest": self.s13.seam_info["r_loc"].content_digest,
            "captured_at_utc": _T_EFF, "clock_attestation_locator": self.ret_clk.to_dict(),
            "legacy_deployment_state_snapshot_locator": self.snap_loc.to_dict(), "legacy_surface_enumeration_contract_locator": self.enum_loc.to_dict(),
            "capture_tool_git_artifact_provenance_locator": self.git_loc.to_dict(), "capture_tool_wheel_build_provenance_locator": self.w15.rw.wheel_prov_loc.to_dict(),
            "deployment_source_locators": src_dicts, "deployment_source_set_digest": compute_deployment_source_set_digest(sources),
            "effective_operations": _s17c._effective_ops(src_dicts),
        }
        _, self.rb_loc = self._put(LegacyDeploymentReadback.SCHEMA, self.rb_core)
        cls_ops = _s17c._classified_ops(src_dicts)
        a_ids, b_ids = [o["operation_id"] for o in cls_ops if o["plane"] == "retire_read"], [o["operation_id"] for o in cls_ops if o["plane"] == "preserve_write"]
        inv_core = {
            **_s17c._inventory_core(), "migration_run_context_locator": self.run.to_dict(),
            "legacy_deployment_readback_locator": self.rb_loc.to_dict(), "legacy_deployment_readback_digest": self.rb_loc.content_digest,
            "legacy_seam_release_locator": self.s13.seam_info["r_loc"].to_dict(), "legacy_seam_release_digest": self.s13.seam_info["r_loc"].content_digest,
            "static_git_source_locators": [self.git_loc.to_dict()], "static_git_source_set_digest": compute_legacy_static_source_set_digest([self.git_loc]),
            "classified_operations": cls_ops, "retired_read_operation_ids_digest": compute_retired_read_id_set_digest(a_ids),
            "preserved_write_operation_ids_digest": compute_preserved_write_id_set_digest(b_ids),
            "inventory_disjointness_digest": compute_legacy_read_write_disjointness_digest(a_ids, b_ids),
            "finalized_at_utc": _T_EFF, "clock_attestation_locator": self.ret_clk.to_dict(),
        }
        _, self.inv_loc = self._put(LegacyReadEndpointInventory.SCHEMA, inv_core)

    def _put_stab_head(self) -> None:
        integ = P1Integrity(self.w14.integrity["key_id"], self.key_reg)
        gen = RetentionRootSetHead("head:s17-gen", self.w15.rw.cell_ref, 0, (), None, _T_AUTH_ISSUED, compute_root_locator_set_digest((), allow_empty=True))
        _, gen_loc = _put_signed_model(self.store, gen, self.key_reg)
        stab_root, _ = build_retention_root(root_id="root:s17-stab", cell_ref=self.w15.rw.cell_ref, migration_run_context_locator=self.run, target_artifact_locator=self.w16.completion_loc, created_at_utc=_T_AUTH_ISSUED, store=self.store, parquet_codec=self.s13.codec, integrity=integ)
        _, stab_r_loc = _put_signed_model(self.store, stab_root, self.key_reg)
        head = RetentionRootSetHead("head:s17-stab", self.w15.rw.cell_ref, 1, (stab_r_loc,), gen_loc, _T_AUTH_ISSUED, compute_root_locator_set_digest((stab_r_loc,), allow_empty=False))
        _, self.stab_head_loc = _put_signed_model(self.store, head, self.key_reg)

    def _put_retirement_effect(self) -> None:
        subj = RetirementTarget(
            subject_kind="retirement_target", migration_run_context_locator=self.run,
            stabilization_period_completion_record_locator=self.w16.completion_loc,
            legacy_read_endpoint_inventory_locator=self.inv_loc, legacy_read_endpoint_inventory_digest=self.inv_loc.content_digest,
            pre_effect_legacy_deployment_readback_locator=self.rb_loc, pre_effect_legacy_deployment_readback_digest=self.rb_loc.content_digest,
            decommission_configuration_digest="sha256:" + "a" * 64, tenant_ref="tenant:ibvi",
            binding_ref="binding:ads-prod", target_resource_ref="resource:legacy-read-plane",
        )
        base = {"migration_run_context_locator": self.run.to_dict(), "action": "legacy_read_retirement", "dag_slot": "retirement_effect_proof"}
        self.ret_auth_doc, self.ret_auth_loc = self._put(AuthorizationReceipt.SCHEMA, {**base, "authorization_id": "auth:s17-ret", "subject": subj.to_dict(), "parameters_digest": "sha256:" + "3" * 64, "predecessor_locators": [self.stab_head_loc.to_dict()], "approving_principal_ref": "principal:ops-01", "single_use_nonce": "nonce-s17-ret", "issued_at_utc": _T_AUTH_ISSUED, "valid_until_utc": _T_AUTH_VALID})
        link = {"authorization_locator": self.ret_auth_loc.to_dict(), "single_use_nonce": "nonce-s17-ret", "subject": subj.to_dict()}
        self.ret_resv_doc, self.ret_resv_loc = self._put(AuthorizationReservationRecord.SCHEMA, {**base, **link, "reservation_id": "resv:s17-ret", "authorization_receipt_digest": self.ret_auth_loc.content_digest, "reservation_status": "consumed", "in_doubt_reason": None, "reserved_at_utc": _T_RESV})
        res_core = {
            **_s17c._ret_result_core(), "migration_run_context_locator": self.run.to_dict(),
            "legacy_read_endpoint_inventory_locator": self.inv_loc.to_dict(), "legacy_read_endpoint_inventory_digest": self.inv_loc.content_digest,
            "reservation_boundary_readback_locator": self.rb_loc.to_dict(), "reservation_boundary_readback_digest": self.rb_loc.content_digest,
            "pre_effect_boundary_readback_locator": self.rb_loc.to_dict(), "pre_effect_boundary_readback_digest": self.rb_loc.content_digest,
            "effective_retirement_at_utc": _T_EFF, "completed_at_utc": _T_DONE, "clock_attestation_locator": self.ret_clk.to_dict(),
        }
        self.ret_res_doc, self.ret_res_loc = self._put(RetirementExecutionResult.SCHEMA, res_core)
        validate_retirement_target_subject(subj, RetirementExecutionResult.from_dict(self.ret_res_doc, require_signed=True))
        self.ret_exec_doc, self.ret_exec_loc = self._put(ExecutionReceipt.SCHEMA, {**base, **link, "execution_id": "exec:s17-ret", "reservation_locator": self.ret_resv_loc.to_dict(), "execution_status": "succeeded", "action_result_locator": self.ret_res_loc.to_dict(), "executed_at_utc": _T_EXEC})
        self.ret_cons_doc, self.ret_cons_loc = self._put(AuthorizationConsumptionRecord.SCHEMA, {**base, "consumption_id": "cons:s17-ret", "authorization_locator": self.ret_auth_loc.to_dict(), "authorization_receipt_digest": self.ret_auth_loc.content_digest, "reservation_locator": self.ret_resv_loc.to_dict(), "execution_locator": self.ret_exec_loc.to_dict(), "single_use_nonce": "nonce-s17-ret", "consumption_status": "consumed", "consumed_at_utc": _T_CONS})
        self.ret_proof_doc, self.ret_proof_loc = self._put(EffectProof.SCHEMA, {**base, "effect_proof_id": "proof:s17-ret", "authorization_locator": self.ret_auth_loc.to_dict(), "reservation_locator": self.ret_resv_loc.to_dict(), "execution_locator": self.ret_exec_loc.to_dict(), "consumption_locator": self.ret_cons_loc.to_dict(), "action_result_locator": self.ret_res_loc.to_dict(), "verified_at_utc": _T_VER})

    def _put_bucket(self, idx: int) -> ArtifactLocator:
        start, end = compute_retirement_bucket_window(_T_EFF, idx)
        mid = start.replace(".000000Z", ".500000Z")
        clk = self.ret_clk.to_dict()
        hbs = [
            {"monitor_ref": "monitor:alpha", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": start, "clock_attestation_locator": clk},
            {"monitor_ref": "monitor:beta", "healthy": True, "status_code": "healthy", "heartbeat_at_utc": mid, "clock_attestation_locator": clk},
        ]
        core = {
            **_s17c._ret_bucket_core(idx), "migration_run_context_locator": self.run.to_dict(),
            "retirement_execution_result_locator": self.ret_res_loc.to_dict(), "retirement_execution_result_digest": self.ret_res_loc.content_digest,
            "legacy_read_endpoint_inventory_locator": self.inv_loc.to_dict(), "legacy_read_endpoint_inventory_digest": self.inv_loc.content_digest,
            "effective_retirement_at_utc": _T_EFF, "bucket_start_at_utc": start, "bucket_end_at_utc": end,
            "monitor_heartbeats": hbs, "evaluated_at_utc": end, "clock_attestation_locator": clk,
        }
        return self._put(RetirementHourBucket.SCHEMA, core)[1]

    def _put_verification_and_completion(self) -> None:
        ver_core = {
            **_s17c._ret_ver_core(), "migration_run_context_locator": self.run.to_dict(),
            "retirement_effect_proof_locator": self.ret_proof_loc.to_dict(),
            "retirement_execution_result_locator": self.ret_res_loc.to_dict(), "retirement_execution_result_digest": self.ret_res_loc.content_digest,
            "legacy_read_endpoint_inventory_locator": self.inv_loc.to_dict(), "legacy_read_endpoint_inventory_digest": self.inv_loc.content_digest,
            "effective_retirement_at_utc": _T_EFF, "coverage_start_at_utc": _T_EFF, "coverage_end_at_utc": self.end_ts,
            "bucket_locators": [b.to_dict() for b in self.buckets], "completed_at_utc": self.end_ts, "clock_attestation_locator": self.ver_clk.to_dict(),
        }
        self.ret_ver_doc, self.ret_ver_loc = self._put(RetirementVerificationRecord.SCHEMA, ver_core)
        cut_ch = self.w15.chains["s15-cutover"]
        man_loc = self.w15.refs["smart_ads/migration_manifest/v1"]
        man_dig = p1_content_digest(self.store.get_json_artifact(man_loc))
        att_loc = self.w15.refs["smart_ads/readiness_attestation/v1"]
        comp_core = {
            "completion_id": "mig-comp-s17", "migration_run_context_locator": self.run.to_dict(),
            "legacy_seam_release_locator": self.s13.seam_info["r_loc"].to_dict(), "legacy_seam_release_digest": self.s13.seam_info["r_loc"].content_digest,
            "readiness_manifest_locator": man_loc.to_dict(), "readiness_manifest_digest": man_dig,
            "manifest_validation_record_locator": self.w15.refs["smart_ads/manifest_validation_record/v1"].to_dict(),
            "readiness_attestation_locator": att_loc.to_dict(), "readiness_attestation_digest": att_loc.content_digest,
            "readiness_attestation_effect_proof_locator": self.w15.readiness_proof.to_dict(),
            "cutover_authorization_locator": cut_ch["auth"].to_dict(), "cutover_reservation_locator": cut_ch["resv"].to_dict(),
            "cutover_execution_locator": cut_ch["execution"].to_dict(), "cutover_consumption_locator": cut_ch["consumption"].to_dict(),
            "cutover_effect_proof_locator": self.w15.cutover_proof.to_dict(),
            "cutover_execution_result_locator": self.w16.cut_loc.to_dict(), "cutover_execution_result_digest": self.w16.cut_loc.content_digest,
            "stabilization_period_completion_record_locator": self.w16.completion_loc.to_dict(),
            "stabilization_period_completion_record_digest": self.w16.completion_loc.content_digest,
            "stabilization_retention_root_set_head_locator": self.stab_head_loc.to_dict(),
            "stabilization_retention_root_set_head_digest": self.stab_head_loc.content_digest,
            "retirement_authorization_locator": self.ret_auth_loc.to_dict(), "retirement_reservation_locator": self.ret_resv_loc.to_dict(),
            "retirement_execution_locator": self.ret_exec_loc.to_dict(), "retirement_consumption_locator": self.ret_cons_loc.to_dict(),
            "retirement_effect_proof_locator": self.ret_proof_loc.to_dict(),
            "retirement_execution_result_locator": self.ret_res_loc.to_dict(), "retirement_execution_result_digest": self.ret_res_loc.content_digest,
            "legacy_read_endpoint_inventory_locator": self.inv_loc.to_dict(), "legacy_read_endpoint_inventory_digest": self.inv_loc.content_digest,
            "retirement_verification_record_locator": self.ret_ver_loc.to_dict(), "retirement_verification_record_digest": self.ret_ver_loc.content_digest,
            "completed_at_utc": self.end_ts, "clock_attestation_locator": self.ver_clk.to_dict(),
        }
        self.comp_doc, self.comp_loc = self._put(MigrationCompletionRecord.SCHEMA, comp_core)


@pytest.fixture(scope="module")
def world() -> _S17World:
    return _S17World()


def test_retention_closure_module_hygiene() -> None:
    expect_no_asserts(Path(__file__))
    expect_line_budgets(Path(__file__))


def test_s17_schemas_are_typed_parsers_not_standalone_stand_ins() -> None:
    reg = retention_schema_registry
    parsers = reg._schema_parsers()
    _expect(len(reg._OTHER_ADR_STANDALONE_SCHEMAS) == 21, f"expected 21 standalone schemas, got {len(reg._OTHER_ADR_STANDALONE_SCHEMAS)}")
    _expect(reg._OTHER_ADR_STANDALONE_SCHEMAS & reg._S17_SCHEMAS == frozenset(), "S17 schemas must not be standalone")
    _expect(reg._POST_CUTOVER_SCHEMAS == reg._S16_SCHEMAS | reg._S17_SCHEMAS and len(reg._POST_CUTOVER_SCHEMAS) == 12, "12 post-cutover schemas")
    _expect(len(parsers) == 117, f"expected 117 parser entries, got {len(parsers)}")
    sample_docs = {
        LegacyDeploymentStateSnapshot.SCHEMA: _s17c._snapshot_core(),
        LegacySurfaceEnumerationContract.SCHEMA: _s17c._enum_core(),
        LegacyDeploymentReadback.SCHEMA: _s17c._readback_core(),
        LegacyReadEndpointInventory.SCHEMA: _s17c._inventory_core(),
        RetirementExecutionResult.SCHEMA: _s17c._ret_result_core(),
        RetirementHourBucket.SCHEMA: _s17c._ret_bucket_core(),
        RetirementVerificationRecord.SCHEMA: _s17c._ret_ver_core(),
        MigrationCompletionRecord.SCHEMA: _s17c._completion_core(),
    }
    for cls in _S17_P1_TYPES:
        parser = parsers[cls.SCHEMA]
        doc = {**sample_docs[cls.SCHEMA], "integrity": _s17c._integrity(signed=False)}
        _expect(type(parser(doc, False)) is cls, f"{cls.SCHEMA} parser must return {cls.__name__}")
        victim = next(k for k in sorted(cls.CORE_KEYS) if k != "$schema")
        for bad, req in (({**doc, "extra_field": 1}, False), ({k: v for k, v in doc.items() if k != victim}, False), (doc, True)):
            with pytest.raises(ClosedValidationError):
                parser(bad, req)


def test_s17_reachability_and_root_verification_with_tamper_rejections(world: _S17World) -> None:
    cl = compute_retention_reachability_graph((world.comp_loc,), store=world.store, parquet_codec=world.s13.codec)
    refs = set(cl.reachable_object_refs)
    for loc in (world.comp_loc, world.ret_ver_loc, world.ret_res_loc, world.ret_proof_loc, world.inv_loc, world.rb_loc, world.snap_loc, world.enum_loc, world.stab_head_loc, world.w16.completion_loc):
        _expect(loc.object_ref in refs, f"{loc.artifact_type} missing from S17 completion closure")
    _expect(all(b.object_ref in refs for b in world.buckets), "all 168 retirement buckets reachable")
    integ = P1Integrity(world.w14.integrity["key_id"], world.key_reg)
    for tgt, tag in ((world.comp_loc, "comp"), (world.ret_ver_loc, "ver"), (world.ret_res_loc, "res")):
        u_root, _ = build_retention_root(root_id=f"root:s17-{tag}", cell_ref=world.w15.rw.cell_ref, migration_run_context_locator=world.run, target_artifact_locator=tgt, created_at_utc=world.end_ts, store=world.store, parquet_codec=world.s13.codec, integrity=integ)
        s_root, _ = _put_signed_model(world.store, u_root, world.key_reg)
        verified = verify_retention_root(s_root, store=world.store, parquet_codec=world.s13.codec)
        _expect(set(s_root.pinned_object_refs) == set(verified.reachable_object_refs) | {world.key_reg.object_ref}, f"{tag} root pin parity")
    dropped = tuple(r for r in s_root.pinned_object_refs if r != world.ret_res_loc.object_ref)
    with pytest.raises(ClosedValidationError):
        verify_retention_root(dataclasses.replace(u_root, pinned_object_refs=dropped, pinned_object_set_digest=compute_object_ref_set_digest(dropped, allow_empty=False)), store=world.store, parquet_codec=world.s13.codec)
    self_ref = dataclasses.replace(u_root, pinned_object_refs=tuple(sorted((*u_root.pinned_object_refs, u_root.locator().object_ref))), pinned_object_set_digest=compute_object_ref_set_digest((*u_root.pinned_object_refs, u_root.locator().object_ref), allow_empty=False))
    with pytest.raises(ClosedValidationError, match="self-referential cycle|mismatch"):
        verify_retention_root(self_ref, store=world.store, parquet_codec=world.s13.codec)
    dangling = ArtifactLocator.for_canonical_bytes(RetirementHourBucket.SCHEMA, canonicalize_jcs({"absent": 1}))
    bad_ver = {k: v for k, v in world.ret_ver_doc.items() if k != "integrity"}
    _, bad_ver_loc = _put_signed_envelope(world.store, RetirementVerificationRecord.SCHEMA, {**bad_ver, "bucket_locators": [dangling.to_dict(), *bad_ver["bucket_locators"][1:]]}, world.key_reg)
    with pytest.raises(ClosedValidationError, match="missing object"):
        compute_retention_reachability_graph((bad_ver_loc,), store=world.store, parquet_codec=world.s13.codec)
    bad_st = type(world.store)(); bad_st._blobs.update(world.store._blobs)
    bad_res = {**world.ret_res_doc, "integrity": {**world.ret_res_doc["integrity"], "content_digest": "sha256:" + "0" * 64}}
    bad_p1_loc = bad_st.put_json_artifact(RetirementExecutionResult.SCHEMA, bad_res)
    with pytest.raises(ClosedValidationError, match="P1 content_digest mismatch"):
        compute_retention_reachability_graph((bad_p1_loc,), store=bad_st, parquet_codec=world.s13.codec)
    bad_st._blobs[world.ret_res_loc.object_ref] = canonicalize_jcs(bad_res)
    with pytest.raises(ClosedValidationError, match="SHA-256 mismatch"):
        compute_retention_reachability_graph((world.ret_res_loc,), store=bad_st, parquet_codec=world.s13.codec)


def test_legacy_read_retirement_effect_envelope_and_visited_proof(world: _S17World) -> None:
    st = type(world.store)(); st._blobs.update(world.store._blobs)
    _expect(retention_effect_checks._validate_non_pr4_effect_envelope(world.ret_auth_doc, AuthorizationReceipt, require_signed=True) == world.ret_auth_doc, "auth valid")
    _expect(retention_effect_checks._validate_non_pr4_effect_envelope(world.ret_proof_doc, EffectProof, require_signed=True) == world.ret_proof_doc, "proof valid")
    for doc, cls, patch in (
        (world.ret_resv_doc, AuthorizationReservationRecord, {"reservation_status": "in_doubt", "in_doubt_reason": "ambiguous_external_effect"}),
        (world.ret_exec_doc, ExecutionReceipt, {"execution_status": "failed"}),
        (world.ret_cons_doc, AuthorizationConsumptionRecord, {"consumption_status": "reserved"}),
    ):
        unsigned_bad = {**doc, **patch, "integrity": _s17c._integrity(signed=False)}
        with pytest.raises(ClosedValidationError, match="non-terminal"):
            retention_effect_checks._validate_non_pr4_effect_envelope(unsigned_bad, cls, require_signed=False)
    _expect(world.ret_proof_loc.object_ref in compute_retention_reachability_graph((world.ret_proof_loc,), store=st, parquet_codec=world.s13.codec).reachable_object_refs, "happy effect proof")
    _check_retirement_effect_failures(world, st)


def _check_retirement_effect_failures(world: _S17World, st: Any) -> None:
    strip = lambda d: {k: v for k, v in d.items() if k != "integrity"}
    prf, ed, cd, res_d = strip(world.ret_proof_doc), strip(world.ret_exec_doc), strip(world.ret_cons_doc), strip(world.ret_res_doc)
    def _rewire_proof(res_patch: dict[str, Any], ed_patch: dict[str, Any] | None = None, cons_ts: str | None = None, ver_ts: str | None = None) -> ArtifactLocator:
        _, r_loc = _put_signed_envelope(st, RetirementExecutionResult.SCHEMA, {**res_d, **res_patch}, world.key_reg)
        _, e_loc = _put_signed_envelope(st, ExecutionReceipt.SCHEMA, {**ed, **(ed_patch or {}), "action_result_locator": r_loc.to_dict()}, world.key_reg)
        _, c_loc = _put_signed_envelope(st, AuthorizationConsumptionRecord.SCHEMA, {**cd, "execution_locator": e_loc.to_dict(), **({"consumed_at_utc": cons_ts} if cons_ts else {})}, world.key_reg)
        return _put_signed_envelope(st, EffectProof.SCHEMA, {**prf, "execution_locator": e_loc.to_dict(), "consumption_locator": c_loc.to_dict(), "action_result_locator": r_loc.to_dict(), **({"verified_at_utc": ver_ts} if ver_ts else {})}, world.key_reg)[1]
    bad_res_prf = _rewire_proof({"target_resource_ref": "resource:wrong"})
    with pytest.raises(ClosedValidationError, match="does not match retirement_execution_result"):
        compute_retention_reachability_graph((bad_res_prf,), store=st, parquet_codec=world.s13.codec)
    eq_c = strip(st.get_json_artifact(world.ret_clk))
    eq_ts = "2026-12-15T11:15:32.000000Z"
    _, eq_cl = _put_signed_envelope(st, ClockAttestation.SCHEMA, {**eq_c, "now_utc": eq_ts}, world.key_reg)
    late_prf = _rewire_proof({"completed_at_utc": eq_ts, "clock_attestation_locator": eq_cl.to_dict()})
    with pytest.raises(ClosedValidationError, match="outside clock interval or >= executed_at_utc"):
        compute_retention_reachability_graph((late_prf,), store=st, parquet_codec=world.s13.codec)
    ex_dt = datetime.fromisoformat(eq_ts.replace("Z", "+00:00"))
    iso_u = lambda ms: (ex_dt + timedelta(milliseconds=ms)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _, c_unc = _put_signed_envelope(st, ClockAttestation.SCHEMA, {**eq_c, "now_utc": eq_ts, "uncertainty_ms": 500, "issued_at_utc": (ex_dt - timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"), "valid_until_utc": (ex_dt + timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")}, world.key_reg)
    unc_prf = _rewire_proof({"completed_at_utc": iso_u(-100), "clock_attestation_locator": c_unc.to_dict()}, ed_patch={"executed_at_utc": iso_u(450)}, cons_ts=iso_u(900), ver_ts=iso_u(950))
    with pytest.raises(ClosedValidationError, match="outside clock interval or >= executed_at_utc"):
        compute_retention_reachability_graph((unc_prf,), store=st, parquet_codec=world.s13.codec)
    early_eff_prf = _rewire_proof({"effective_retirement_at_utc": "2026-12-15T10:59:30.000000Z"})
    with pytest.raises(ClosedValidationError, match="outside reserved_at_utc..completed_at_utc"):
        compute_retention_reachability_graph((early_eff_prf,), store=st, parquet_codec=world.s13.codec)


def test_post_cutover_checkpoint_retained_proofs(world: _S17World) -> None:
    st = type(world.store)(); st._blobs.update(world.store._blobs)
    verify_cp = retention_effect_checks._verify_post_cutover_checkpoint_retained_proofs
    verify_cp(st, (world.ret_res_loc, world.ret_proof_loc), label="s17-ep")
    verify_cp(st, (world.ret_res_loc, world.ret_ver_loc), label="s17-ver")
    with pytest.raises(ClosedValidationError, match="requires its retained EffectProof or RetirementVerificationRecord"):
        verify_cp(st, (world.ret_res_loc,), label="s17-missing")
    bad_ver = {k: v for k, v in world.ret_ver_doc.items() if k != "integrity"}
    _, bad_ver_loc = _put_signed_envelope(st, RetirementVerificationRecord.SCHEMA, {**bad_ver, "retirement_effect_proof_locator": world.w15.cutover_proof.to_dict()}, world.key_reg)
    with pytest.raises(ClosedValidationError, match="effect proof mismatch"):
        verify_cp(st, tuple(sorted((world.ret_res_loc, bad_ver_loc), key=lambda l: canonicalize_jcs(l.to_dict()))), label="s17-mismatch")
