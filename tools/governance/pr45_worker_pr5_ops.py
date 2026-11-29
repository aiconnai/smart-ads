"""Embedded PR 5 worker action handlers executed inside the isolated `--wheel` subprocess."""
from __future__ import annotations

from typing import Final

WORKER_PR5_OPS_SOURCE: Final[str] = r'''from smart_ads.adapters.consumer.routing_analyzer import Cpython312AstConsumerRoutingAnalyzer
from smart_ads.analytics.reporting import CanonicalReportInput, ReportExecution
from smart_ads.analytics.results import AnalysisResult
from smart_ads.application.conductor import ConductorRunInput, conduct_offline_run
from smart_ads.application.consumer_verification import (
    verify_consumer_deployment_readback,
    verify_consumer_feature_flag_contract,
    verify_ibvi_ads_delegation_contract,
    verify_tripartite_target,
)
from smart_ads.application.curation_pipeline import verify_algorithm_provenance_identity
from smart_ads.application.mcp_read_handler import McpVerifiedReadIndex, VerifiedStoreMcpReadHandler
from smart_ads.application.seam_parity import (
    build_seam_parity_record,
    verify_legacy_seam_release,
    verify_seam_parity_record,
)
from smart_ads.contracts.consumer import (
    ConsumerDeploymentReadback,
    ConsumerFeatureFlagContract,
    IbviAdsDelegationContext,
    IbviAdsDelegationContract,
    TripartiteTarget,
)
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.domain.catalog import DatasetSnapshot
from smart_ads.domain.registry import PrivateRegistrySnapshot
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.transports.mcp.delegation import (
    McpDelegationContext,
    McpRuntimeContext,
    project_delegation_envelope_to_mcp_context,
)
from smart_ads.transports.mcp.gateway import AdmittedMcpRequest
from smart_ads.transports.mcp.protocol import McpProtocolRejection
from smart_ads.transports.mcp.schemas import validate_mcp_method_params


def _decode_bytes_input(
    mapping: Mapping[str, Any], base_key: str, *, required: bool, label: str
) -> bytes | None:
    b64_val = mapping.get(f"{base_key}_b64")
    utf8_val = mapping.get(f"{base_key}_utf8")
    if b64_val is not None and utf8_val is not None:
        raise ClosedValidationError(f"{label}: provide only one of {base_key}_b64 or {base_key}_utf8")
    if b64_val is not None:
        return _decode_b64_bytes(b64_val, label=f"{label}.{base_key}_b64")
    if utf8_val is not None:
        if type(utf8_val) is not str:
            raise ClosedValidationError(f"{label}.{base_key}_utf8: expected str")
        return utf8_val.encode("utf-8")
    if required:
        raise ClosedValidationError(f"{label}: missing {base_key}_b64 or {base_key}_utf8")
    return None


def _parse_delegation_ctx(
    raw_ctx: Mapping[str, Any], *, store: CellObjectStorePort, require_signed: bool, label: str
) -> McpDelegationContext | None:
    loc_raw = raw_ctx.get("delegation_context_locator")
    inline_raw = raw_ctx.get("delegation_context")
    if loc_raw is not None and inline_raw is not None:
        raise ClosedValidationError(f"{label}: provide locator or inline delegation_context, not both")
    if loc_raw is not None:
        del_loc = _parse_locator(loc_raw, expected_type=IbviAdsDelegationContext.SCHEMA)
        env = IbviAdsDelegationContext.from_dict(store.get_json_artifact(del_loc), require_signed=require_signed)
        return project_delegation_envelope_to_mcp_context(env, locator=del_loc, require_signed=require_signed)
    if inline_raw is None:
        return None
    if not isinstance(inline_raw, Mapping):
        raise ClosedValidationError(f"{label}.delegation_context: expected JSON object")
    ctx = McpDelegationContext(
        schema=inline_raw.get("schema") or inline_raw.get("$schema"),
        route=inline_raw.get("route"),
        host_conductor_ref=inline_raw.get("host_conductor_ref"),
        front_ref=inline_raw.get("front_ref"),
        profile_ref=inline_raw.get("profile_ref"),
        tenant_ref=inline_raw.get("tenant_ref"),
        binding_ref=inline_raw.get("binding_ref"),
        resource_scope_ref=inline_raw.get("resource_scope_ref"),
        allowed_method=inline_raw.get("allowed_method"),
        policy_digest=inline_raw.get("policy_digest"),
        issued_at_utc=inline_raw.get("issued_at_utc"),
        valid_until_utc=inline_raw.get("valid_until_utc"),
        nonce=inline_raw.get("nonce"),
        locator=_parse_locator(inline_raw.get("locator"), expected_type=IbviAdsDelegationContext.SCHEMA),
    )
    ctx.validate()
    stored_del = IbviAdsDelegationContext.from_dict(
        store.get_json_artifact(ctx.locator), require_signed=require_signed
    )
    if project_delegation_envelope_to_mcp_context(stored_del, locator=ctx.locator, require_signed=require_signed) != ctx:
        raise ClosedValidationError(f"{label}.delegation_context: mismatch against stored IbviAdsDelegationContext")
    return ctx


def _parse_mcp_runtime_ctx(
    raw: object, *, store: CellObjectStorePort, require_signed: bool, label: str
) -> McpRuntimeContext | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ClosedValidationError(f"{label}: expected JSON object or null")
    deleg = _parse_delegation_ctx(raw, store=store, require_signed=require_signed, label=label)
    rt = McpRuntimeContext(raw.get("clock_lower_utc"), raw.get("clock_upper_utc"), deleg)
    rt.validate_clock_bounds()
    return rt


def _parse_scope_inventory_locators(raw: object) -> dict[tuple[str, str, str], tuple[ArtifactLocator, ...]]:
    if not isinstance(raw, list):
        raise ClosedValidationError("mcp_index_spec.scope_inventory_locators: expected JSON array")
    out: dict[tuple[str, str, str], tuple[ArtifactLocator, ...]] = {}
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ClosedValidationError(f"scope_inventory_locators[{idx}]: expected JSON object")
        key = (item.get("tenant_ref"), item.get("binding_ref"), item.get("resource_scope_ref"))
        if not all(type(x) is str and x for x in key):
            raise ClosedValidationError(f"scope_inventory_locators[{idx}]: invalid scope refs")
        if key in out:
            raise ClosedValidationError(f"scope_inventory_locators[{idx}]: duplicate scope key")
        out[key] = _parse_locators(
            item.get("inventory_locators"), expected_type=ExpectedResourceInventory.SCHEMA,
            label=f"scope_inventory_locators[{idx}].inventory_locators",
        )
    return out


def _parse_findings_entries(raw: object) -> tuple[Any, ...]:
    if not isinstance(raw, list):
        raise ClosedValidationError("mcp_index_spec.findings_entries: expected JSON array")
    out: list[Any] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ClosedValidationError(f"findings_entries[{idx}]: expected JSON object")
        eval_raw = item.get("eval_spec")
        if isinstance(eval_raw, Mapping) and eval_raw.get("$schema") == ArtifactLocator.SCHEMA:
            eval_spec: Any = _parse_locator(eval_raw, expected_type=ReportExecution.SCHEMA)
        else:
            eval_spec = CanonicalReportInput.from_dict(eval_raw)
        out.append((
            _parse_locator(item.get("dataset_snapshot_locator"), expected_type=DatasetSnapshot.SCHEMA),
            item.get("tenant_ref"), item.get("binding_ref"), item.get("resource_scope_ref"),
            _parse_locator(item.get("analysis_execution_locator"), expected_type=AnalysisExecution.SCHEMA),
            _parse_locator(item.get("certification_record_locator"), expected_type="smart_ads/certification_record/v1"),
            _parse_locators(item.get("finding_locators"), expected_type=Finding.SCHEMA, label=f"findings_entries[{idx}].finding_locators"),
            eval_spec,
        ))
    return tuple(out)


def _parse_summary_entries(raw: object) -> tuple[Any, ...]:
    if not isinstance(raw, list):
        raise ClosedValidationError("mcp_index_spec.summary_report_entries: expected JSON array")
    out: list[Any] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ClosedValidationError(f"summary_report_entries[{idx}]: expected JSON object")
        out.append((
            _parse_locator(item.get("dataset_snapshot_locator"), expected_type=DatasetSnapshot.SCHEMA),
            item.get("tenant_ref"), item.get("binding_ref"), item.get("resource_scope_ref"),
            item.get("cadence"), item.get("period_start_date"), item.get("period_end_date"),
            _parse_locator(item.get("report_execution_locator"), expected_type=ReportExecution.SCHEMA),
        ))
    return tuple(out)


def _parse_mcp_index_spec(
    raw: object, *, store: CellObjectStorePort, verifier: P1SignatureVerifierPort | None, require_signed: bool
) -> McpVerifiedReadIndex:
    if not isinstance(raw, Mapping):
        raise ClosedValidationError("params.mcp_index_spec: expected JSON object")
    return McpVerifiedReadIndex.build(
        _parse_locator(raw.get("active_dataset_snapshot_locator"), expected_type=DatasetSnapshot.SCHEMA),
        _parse_locator(raw.get("registry_snapshot_locator"), expected_type=PrivateRegistrySnapshot.SCHEMA),
        _parse_scope_inventory_locators(raw.get("scope_inventory_locators")),
        _parse_findings_entries(raw.get("findings_entries", [])),
        _parse_summary_entries(raw.get("summary_report_entries", [])),
        store=store,
        parquet_codec=StdlibParquetLandingCodec(),
        signature_verifier=verifier,
        require_signed=require_signed,
    )


def _parse_seam_cases_and_projector(
    params: Mapping[str, Any], *, store: CellObjectStorePort, require_signed: bool
) -> tuple[dict[str, tuple[SeamDualProjectionCase, ...]], ReplaySeamLegacyProjector]:
    raw_cases = params.get("cases_by_surface")
    if not isinstance(raw_cases, Mapping):
        raise ClosedValidationError("params.cases_by_surface: expected JSON object")
    cases: dict[str, tuple[SeamDualProjectionCase, ...]] = {}
    for surface_id, items in raw_cases.items():
        if type(surface_id) is not str or not isinstance(items, list):
            raise ClosedValidationError("cases_by_surface: expected mapping of str -> JSON array")
        parsed_list: list[SeamDualProjectionCase] = []
        for idx, item in enumerate(items):
            if not isinstance(item, Mapping):
                raise ClosedValidationError(f"cases_by_surface[{surface_id!r}][{idx}]: expected object")
            wire_bytes = _decode_bytes_input(
                item, "mcp_wire_request", required=True, label=f"cases_by_surface[{surface_id!r}][{idx}]"
            )
            rt = _parse_mcp_runtime_ctx(
                item.get("mcp_runtime_context"), store=store, require_signed=require_signed,
                label=f"cases_by_surface[{surface_id!r}][{idx}].mcp_runtime_context",
            )
            parsed_list.append(SeamDualProjectionCase(
                item.get("case_id"), item.get("surface_id"), wire_bytes, rt, item.get("legacy_input_payload", {}),
            ))
        cases[surface_id] = tuple(parsed_list)
    raw_proj = params.get("legacy_projections")
    if not isinstance(raw_proj, list):
        raise ClosedValidationError("params.legacy_projections: expected JSON array")
    proj_map: dict[tuple[str, str, str], Mapping[str, Any]] = {}
    for idx, entry in enumerate(raw_proj):
        if not isinstance(entry, Mapping):
            raise ClosedValidationError(f"legacy_projections[{idx}]: expected JSON object")
        key = (entry.get("surface_id"), entry.get("mapping_contract_ref"), entry.get("case_id"))
        if key in proj_map:
            raise ClosedValidationError(f"legacy_projections[{idx}]: duplicate key {key!r}")
        proj_map[key] = entry.get("wire")
    return cases, ReplaySeamLegacyProjector(proj_map)


def _verify_alg_identity_provenance(
    identity: AlgorithmProvenanceIdentity, *, expected_schema_id: str,
    store: CellObjectStorePort, require_signed: bool,
) -> AlgorithmProvenanceIdentity:
    if identity.schema_id != expected_schema_id:
        raise ClosedValidationError(f"algorithm_identity.schema_id: expected {expected_schema_id!r}")
    raw_prov = store.get_json_artifact(identity.git_artifact_provenance_locator)
    prov = GitArtifactProvenance.from_dict(raw_prov, require_signed=require_signed)
    verify_algorithm_provenance_identity(identity, prov)
    return identity


def _op_build_seam_parity_record(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    _assert_unsigned_params_integrities(params)
    unsigned_int = _parse_optional_unsigned_integrity(params.get("integrity"), label="params.integrity")
    require_signed = ctx["require_signed"]
    verifier = ctx["verifier"]
    wt_store = WriteThroughVerifyingStore(ctx["store"], verifier=verifier, require_signed=require_signed)
    index = _parse_mcp_index_spec(
        params.get("mcp_index_spec"), store=wt_store, verifier=verifier, require_signed=require_signed
    )
    cases, projector = _parse_seam_cases_and_projector(params, store=wt_store, require_signed=require_signed)
    head_loc = _parse_locator(params.get("expected_active_decomposition_head_locator"), expected_type="smart_ads/decomposition_manifest_head/v1")
    rel_loc = _parse_locator(params.get("legacy_seam_release_locator"), expected_type=LegacySeamRelease.SCHEMA)
    prov_loc = _parse_locator(params.get("wheel_build_provenance_locator"), expected_type="smart_ads/wheel_build_provenance/v1")
    seam_bytes = _decode_bytes_input(params, "seam_raw_bytes", required=True, label="params")
    seam_alg = AlgorithmProvenanceIdentity.from_dict(params.get("seam_adapter_algorithm_identity"))
    if require_signed:
        verify_legacy_seam_release(
            rel_loc, expected_active_decomposition_head_locator=head_loc, seam_raw_bytes=seam_bytes,
            store=wt_store, signature_verifier=verifier, require_signed=True,
        )
        _verify_alg_identity_provenance(
            seam_alg, expected_schema_id=SeamParityRecord.SCHEMA, store=wt_store, require_signed=True
        )
    record, loc = build_seam_parity_record(
        legacy_seam_release_locator=rel_loc, expected_active_decomposition_head_locator=head_loc,
        wheel_build_provenance_locator=prov_loc, wheel_digest=params.get("wheel_digest"),
        seam_adapter_algorithm_identity=seam_alg, evaluated_at_utc=params.get("evaluated_at_utc"),
        seam_raw_bytes=seam_bytes, cases_by_surface=cases, canonical_handler=VerifiedStoreMcpReadHandler(index),
        legacy_projector=projector, store=wt_store, integrity=unsigned_int,
        signature_verifier=None, require_signed=False,
    )
    return {"status": "PASS", "envelope": record.to_dict(), "locator": loc.to_dict()}


def _op_verify_seam_parity_record(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    raw_in = params.get("input")
    if not isinstance(raw_in, Mapping):
        raise ClosedValidationError("verify_seam_parity_record: params.input must be JSON object")
    require_signed = ctx["require_signed"]
    verifier = ctx["verifier"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=verifier, require_signed=require_signed)
    record = SeamParityRecord.from_dict(raw_in, require_signed=require_signed)
    is_signed = record.integrity is not None and record.integrity.is_signed
    if verifier is not None and (require_signed or is_signed):
        verifier.verify_p1_envelope_signature(
            envelope=raw_in, domain_prefix=SeamParityRecord.P1_DOMAIN_PREFIX, store=ro_store
        )
    index = _parse_mcp_index_spec(
        params.get("mcp_index_spec"), store=ro_store, verifier=verifier, require_signed=require_signed
    )
    cases, projector = _parse_seam_cases_and_projector(params, store=ro_store, require_signed=require_signed)
    head_loc = _parse_locator(params.get("expected_active_decomposition_head_locator"), expected_type="smart_ads/decomposition_manifest_head/v1")
    seam_bytes = _decode_bytes_input(params, "seam_raw_bytes", required=True, label="params")
    verified = verify_seam_parity_record(
        record, expected_active_decomposition_head_locator=head_loc, seam_raw_bytes=seam_bytes,
        cases_by_surface=cases, canonical_handler=VerifiedStoreMcpReadHandler(index),
        legacy_projector=projector, store=ro_store, signature_verifier=verifier, require_signed=require_signed,
    )
    return {
        "status": "PASS",
        "parity_status": verified.parity_status,
        "surface_count": len(verified.surface_comparisons),
    }


def _parse_model_or_locator(
    raw_obj: object, raw_loc: object, cls: Any, *, require_signed: bool, label: str
) -> Any:
    if raw_obj is not None and raw_loc is not None:
        raise ClosedValidationError(f"{label}: provide locator or inline object, not both")
    if raw_loc is not None:
        return _parse_locator(raw_loc, expected_type=cls.SCHEMA)
    if isinstance(raw_obj, Mapping) and raw_obj.get("$schema") == ArtifactLocator.SCHEMA:
        return _parse_locator(raw_obj, expected_type=cls.SCHEMA)
    return cls.from_dict(raw_obj, require_signed=require_signed)


def _verify_consumer_readback_mode(
    params: Mapping[str, Any], *, analyzer: Cpython312AstConsumerRoutingAnalyzer,
    ro_store: ReadOnlyGuardStore, verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> dict[str, Any]:
    rb_ref = _parse_model_or_locator(
        params.get("readback"), params.get("readback_locator"),
        ConsumerDeploymentReadback, require_signed=require_signed, label="readback",
    )
    cond_bytes = _decode_bytes_input(params, "conductor_raw_bytes", required=True, label="params")
    eval_clk = None
    if params.get("evaluation_clock_attestation") is not None or params.get("evaluation_clock_attestation_locator") is not None:
        eval_clk = _parse_model_or_locator(
            params.get("evaluation_clock_attestation"), params.get("evaluation_clock_attestation_locator"),
            ClockAttestation, require_signed=require_signed, label="evaluation_clock_attestation",
        )
    verified = verify_consumer_deployment_readback(
        rb_ref, max_clock_uncertainty_ms=params.get("max_clock_uncertainty_ms"),
        max_capture_age_seconds=params.get("max_capture_age_seconds"), conductor_raw_bytes=cond_bytes,
        routing_analyzer=analyzer, store=ro_store, evaluation_clock_attestation=eval_clk,
        signature_verifier=verifier, require_signed=require_signed,
    )
    return {
        "status": "PASS", "mode": "readback", "verified": True,
        "locator": verified.locator().to_dict(), "capture_replay_digest": verified.capture_replay_digest,
        "live_default_enabled": verified.live_default_enabled,
    }


def _verify_consumer_tripartite_mode(
    params: Mapping[str, Any], *, analyzer: Cpython312AstConsumerRoutingAnalyzer,
    ro_store: ReadOnlyGuardStore, verifier: P1SignatureVerifierPort | None, require_signed: bool,
) -> dict[str, Any]:
    eval_clk = None
    if params.get("evaluation_clock_attestation") is not None or params.get("evaluation_clock_attestation_locator") is not None:
        eval_clk = _parse_model_or_locator(
            params.get("evaluation_clock_attestation"), params.get("evaluation_clock_attestation_locator"),
            ClockAttestation, require_signed=require_signed, label="evaluation_clock_attestation",
        )
    rb_loc = None
    if params.get("deployment_readback_locator") is not None:
        rb_loc = _parse_locator(params["deployment_readback_locator"], expected_type=ConsumerDeploymentReadback.SCHEMA)
    verified = verify_tripartite_target(
        TripartiteTarget.from_dict(params.get("target")),
        expected_run_locator=_parse_locator(params.get("expected_run_locator"), expected_type="smart_ads/migration_run_context/v1"),
        expected_active_decomposition_head_locator=_parse_locator(params.get("expected_active_decomposition_head_locator"), expected_type="smart_ads/decomposition_manifest_head/v1"),
        wheel_boundary_report_locator=_parse_locator(params.get("wheel_boundary_report_locator"), expected_type="smart_ads/wheel_boundary_report/v1"),
        certification_7a_locator=_parse_locator(params.get("certification_7a_locator"), expected_type="smart_ads/certification_7a_record/v1"),
        gov1_convergence_locator=_parse_locator(params.get("gov1_convergence_locator"), expected_type="smart_ads/gov1_convergence_record/v1"),
        seam_raw_bytes=_decode_bytes_input(params, "seam_raw_bytes", required=True, label="params"),
        conductor_raw_bytes=_decode_bytes_input(params, "conductor_raw_bytes", required=True, label="params"),
        routing_analyzer=analyzer, store=ro_store,
        adapter_raw_bytes=_decode_bytes_input(params, "adapter_raw_bytes", required=False, label="params"),
        feature_flag_raw_bytes=_decode_bytes_input(params, "feature_flag_raw_bytes", required=False, label="params"),
        deployment_readback_locator=rb_loc,
        max_clock_uncertainty_ms=params.get("max_clock_uncertainty_ms", 1000),
        max_capture_age_seconds=params.get("max_capture_age_seconds", 300),
        evaluation_clock_attestation=eval_clk, signature_verifier=verifier, require_signed=require_signed,
    )
    return {"status": "PASS", "mode": "tripartite", "verified": True, "tripartite_digest": verified.tripartite_digest}


def _op_verify_consumer_delegation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    require_signed = ctx["require_signed"]
    verifier = ctx["verifier"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=verifier, require_signed=require_signed)
    analyzer = Cpython312AstConsumerRoutingAnalyzer()
    mode = params.get("mode")
    if mode == "delegation":
        c_ref = _parse_model_or_locator(params.get("contract"), params.get("contract_locator"), IbviAdsDelegationContract, require_signed=require_signed, label="contract")
        cond_b = _decode_bytes_input(params, "conductor_raw_bytes", required=True, label="params")
        v = verify_ibvi_ads_delegation_contract(c_ref, conductor_raw_bytes=cond_b, store=ro_store, signature_verifier=verifier, require_signed=require_signed)
        return {"status": "PASS", "mode": "delegation", "verified": True, "locator": v.locator().to_dict(), "delegated_route": v.delegated_route, "consumer_commit_sha": v.consumer_commit_sha}
    if mode == "feature_flag":
        c_ref = _parse_model_or_locator(params.get("contract"), params.get("contract_locator"), ConsumerFeatureFlagContract, require_signed=require_signed, label="contract")
        v = verify_consumer_feature_flag_contract(
            c_ref,
            adapter_raw_bytes=_decode_bytes_input(params, "adapter_raw_bytes", required=True, label="params"),
            feature_flag_raw_bytes=_decode_bytes_input(params, "feature_flag_raw_bytes", required=True, label="params"),
            conductor_raw_bytes=_decode_bytes_input(params, "conductor_raw_bytes", required=True, label="params"),
            routing_analyzer=analyzer, store=ro_store, signature_verifier=verifier, require_signed=require_signed,
        )
        return {"status": "PASS", "mode": "feature_flag", "verified": True, "locator": v.locator().to_dict(), "flag_key": v.flag_key, "default_enabled": v.default_enabled, "enabled_smart_ads_route": v.enabled_smart_ads_route}
    if mode == "readback":
        return _verify_consumer_readback_mode(params, analyzer=analyzer, ro_store=ro_store, verifier=verifier, require_signed=require_signed)
    if mode == "tripartite":
        return _verify_consumer_tripartite_mode(params, analyzer=analyzer, ro_store=ro_store, verifier=verifier, require_signed=require_signed)
    raise ClosedValidationError(f"verify_consumer_delegation: unsupported mode {mode!r}")


def _parse_and_verify_resolved_results(
    raw: object, *, ro_store: ReadOnlyGuardStore, verifier: P1SignatureVerifierPort | None, require_signed: bool
) -> tuple[AnalysisResult, ...]:
    if not isinstance(raw, list) or not raw:
        raise ClosedValidationError("params.resolved_analysis_results: expected non-empty JSON array")
    out: list[AnalysisResult] = []
    for idx, item in enumerate(raw):
        if isinstance(item, Mapping) and item.get("$schema") == ArtifactLocator.SCHEMA:
            raw_env: Mapping[str, Any] = ro_store.get_json_artifact(_parse_locator(item, expected_type=AnalysisResult.SCHEMA))
        elif isinstance(item, Mapping):
            raw_env = item
        else:
            raise ClosedValidationError(f"resolved_analysis_results[{idx}]: expected object")
        parsed = AnalysisResult.from_dict(raw_env, require_signed=require_signed)
        is_signed = parsed.integrity is not None and parsed.integrity.is_signed
        if verifier is not None and (require_signed or is_signed):
            verifier.verify_p1_envelope_signature(
                envelope=raw_env, domain_prefix=ADR_P1_DOMAIN_PREFIXES[AnalysisResult.SCHEMA], store=ro_store
            )
        out.append(parsed)
    return tuple(out)


def _op_run_offline_conductor(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    _assert_unsigned_params_integrities(params)
    cert_int = _parse_optional_unsigned_integrity(
        params.get("certification_integrity"), label="params.certification_integrity"
    )
    require_signed = ctx["require_signed"]
    verifier = ctx["verifier"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=verifier, require_signed=require_signed)
    resolved_res = _parse_and_verify_resolved_results(
        params.get("resolved_analysis_results"), ro_store=ro_store, verifier=verifier, require_signed=require_signed
    )
    intel_alg = AlgorithmProvenanceIdentity.from_dict(params.get("intelligence_algorithm_identity"))
    _verify_alg_identity_provenance(
        intel_alg, expected_schema_id=Finding.SCHEMA, store=ro_store, require_signed=require_signed
    )
    attested = _parse_attested_inputs(params.get("attested_certification_inputs"))
    run_in = ConductorRunInput(
        migration_run_context_locator=_parse_locator(params.get("migration_run_context_locator"), expected_type="smart_ads/migration_run_context/v1"),
        dataset_snapshot_locator=_parse_locator(params.get("dataset_snapshot_locator"), expected_type=DatasetSnapshot.SCHEMA),
        expected_resource_inventory_locator=_parse_locator(params.get("expected_resource_inventory_locator"), expected_type=ExpectedResourceInventory.SCHEMA),
        analysis_policy_locator=_parse_locator(params.get("analysis_policy_locator"), expected_type=AnalysisPolicy.SCHEMA),
        analysis_execution_locator=_parse_locator(params.get("analysis_execution_locator"), expected_type=AnalysisExecution.SCHEMA),
        evaluation_instant_utc=params.get("evaluation_instant_utc"),
        window_end_date=params.get("window_end_date"),
        attested_certification_inputs=attested,
        resolved_analysis_results=resolved_res,
        certification_integrity=cert_int,
        store=ro_store,
        parquet_codec=StdlibParquetLandingCodec(),
        signature_verifier=None,
        require_signed=False,
    )
    outcome = conduct_offline_run(run_input=run_in, intelligence=BuiltinRuleOfflineIntelligence(intel_alg))
    return {
        "status": "PASS",
        "outcome": outcome.to_dict(),
        "certification_record": outcome.certification_record.to_dict(),
    }


def _parse_admitted_mcp_request(
    raw: object, *, idx: int, store: CellObjectStorePort, require_signed: bool
) -> AdmittedMcpRequest:
    if not isinstance(raw, Mapping):
        raise ClosedValidationError(f"requests[{idx}]: expected JSON object")
    req_id = raw.get("request_id")
    method = raw.get("method")
    if type(method) is not str:
        raise ClosedValidationError(f"requests[{idx}].method: expected str")
    raw_params = raw.get("params")
    parsed_params = validate_mcp_method_params(method, raw_params is not None, raw_params, request_id=req_id)
    if isinstance(parsed_params, McpProtocolRejection):
        raise ClosedValidationError(f"requests[{idx}]: {parsed_params.case_id}: {parsed_params.message}")
    deleg = _parse_delegation_ctx(raw, store=store, require_signed=require_signed, label=f"requests[{idx}]")
    if deleg is None:
        raise ClosedValidationError(f"requests[{idx}]: missing delegation_context or delegation_context_locator")
    return AdmittedMcpRequest(
        request_id=req_id, method=method, params=parsed_params, delegation_context=deleg,
        clock_lower_utc=raw.get("clock_lower_utc"), clock_upper_utc=raw.get("clock_upper_utc"),
    )


def _op_verify_mcp_read_handler(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    require_signed = ctx["require_signed"]
    verifier = ctx["verifier"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=verifier, require_signed=require_signed)
    index = _parse_mcp_index_spec(
        params.get("mcp_index_spec"), store=ro_store, verifier=verifier, require_signed=require_signed
    )
    handler = VerifiedStoreMcpReadHandler(index)
    raw_reqs = params.get("requests")
    if not isinstance(raw_reqs, list) or not raw_reqs:
        raise ClosedValidationError("verify_mcp_read_handler: params.requests must be non-empty JSON array")
    outputs: list[dict[str, Any]] = []
    for idx, raw_req in enumerate(raw_reqs):
        admitted = _parse_admitted_mcp_request(raw_req, idx=idx, store=ro_store, require_signed=require_signed)
        outputs.append(dict(handler.handle(admitted)))
    return {"status": "PASS", "results": outputs}


PR5_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        "build_seam_parity_record": _op_build_seam_parity_record,
        "verify_seam_parity_record": _op_verify_seam_parity_record,
        "verify_consumer_delegation": _op_verify_consumer_delegation,
        "run_offline_conductor": _op_run_offline_conductor,
        "verify_mcp_read_handler": _op_verify_mcp_read_handler,
    }
)
'''
