"""Embedded Subprojeto 15 Gate-4 / cutover governance worker handlers for `--wheel`.

The worker binds the 4 S15 verifiers (manifest validation record, readiness attestation, Gate-4 verification record and
cutover execution result). Every non-JSON input (`ManifestReplayInputs`, the routing analyzer, the Parquet codec, the
signature verifier and the read-only store) is constructed inside the isolated wheel subprocess, never by the caller.
"""
from __future__ import annotations

from typing import Final

WORKER_GATE4_OPS_SOURCE: Final[str] = r'''import base64
import dataclasses
import inspect

from smart_ads.adapters.consumer.routing_analyzer import Cpython312AstConsumerRoutingAnalyzer
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.analytics.reporting import CanonicalReportInput, ReportExecution
from smart_ads.analytics.results import AnalysisExecution
from smart_ads.application.mcp_read_handler import McpVerifiedReadIndex, VerifiedStoreMcpReadHandler
from smart_ads.application.gate4_cutover_verification import (
    ExpectedGate4VerifierIdentity,
    verify_cutover_execution_result,
    verify_gate4_verification_record,
)
from smart_ads.application.readiness_attestation_verification import verify_readiness_attestation
from smart_ads.application.readiness_manifest_verification import (
    ExpectedValidatorIdentity,
    ManifestReplayInputs,
    verify_manifest_validation_record,
)
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from smart_ads.contracts.consumer import IbviAdsDelegationContext
from smart_ads.domain.catalog import DatasetSnapshot
from smart_ads.domain.registry import ExpectedResourceInventory, PrivateRegistrySnapshot
from smart_ads.transports.mcp.delegation import McpRuntimeContext, project_delegation_envelope_to_mcp_context

_GATE4_INJECTED_NAMES = frozenset(
    {"store", "signature_verifier", "step2_signature_verifier", "require_signed", "parquet_codec"}
)
_GATE4_LOCATOR_SCHEMA = ArtifactLocator.SCHEMA
_GATE4_CLI_DIGEST = "_cli_pinned_registry_digest"
_GATE4_CLI_UNPINNED = "_cli_allow_unpinned"
_GATE4_HEAD_SCHEMA = "smart_ads/decomposition_manifest_head/v1"
# Every top-level P1 issuance/action instant across PR4/PR5/S13/S14/S15; the worker core only checks the first one it finds.
_GATE4_TS_FIELDS = (
    "accepted_at_utc", "acked_at_utc", "activated_at_utc", "adjudicated_at_utc", "admitted_at_utc",
    "assembled_at_utc", "attested_at_utc", "captured_at_utc", "certified_at_utc", "committed_at_utc",
    "completed_at_utc", "consumed_at_utc", "created_at_utc", "decided_at_utc", "drained_at_utc",
    "effective_cutover_at_utc", "evaluated_at_utc", "executed_at_utc", "finalized_at_utc",
    "generated_at_utc", "issued_at_utc", "log_captured_at_utc", "published_at_utc", "readback_at_utc",
    "reconciled_at_utc", "recorded_at_utc", "reserved_at_utc", "resolved_at_utc", "revalidated_at_utc",
    "toggled_at_utc", "transitioned_at_utc", "validated_at_utc", "verified_at_utc",
    "lower_bound_utc", "upper_bound_utc",
    # B-1: the attested instant of a `clock_attestation/v1` and the legacy PR4/PR5 issuance names.
    "now_utc", "created_at", "generated_at", "certificate_issued_at_utc",
)
# Future deadlines, never signing instants: bounding them by the signer key validity would be wrong.
_GATE4_TS_EXCLUDED = frozenset({"valid_until_utc", "shadow_authorization_expires_at_utc"})
_GATE4_NESTED_TS = {
    "smart_ads/certification_7b_record/v1": (("candidate_execution", "retrieved_at_utc"), ("reference_execution", "retrieved_at_utc")),
    "smart_ads/collection_result/v1": (("retrieval_context", "retrieved_at_utc"),),
}
# Schemas that genuinely carry no envelope signing/execution instant; every other signed envelope fails closed without one.
_GATE4_TIMELESS_SCHEMAS = frozenset({
    "smart_ads/business_calendar/v1", "smart_ads/consumer_feature_flag_contract/v1", "smart_ads/ibvi_ads_delegation_contract/v1",
    "smart_ads/legacy_seam_contract/v1", "smart_ads/legacy_seam_release/v1", "smart_ads/decomposition_manifest/v1",
    "smart_ads/native_request_projection/v1", "smart_ads/pipeboard_phase1_contract/v1", "smart_ads/expected_resource_inventory/v1",
    "smart_ads/tolerance_profile/v1", "smart_ads/operational_read_evidence/v1", "smart_ads/sanitized_candidate_fact_set/v1",
    "smart_ads/certification_record/v1", "smart_ads/finding/v1", "smart_ads/formula_bundle/v1", "smart_ads/base_metric_definition/v1",
    "smart_ads/gate2_authority_policy/v1", "smart_ads/protected_merge_evidence/v1", "smart_ads/analysis_execution/v1",
    "smart_ads/analysis_policy/v1", "smart_ads/analysis_replay_input_bundle/v1", "smart_ads/analysis_result/v1",
    "smart_ads/analysis_result_schema/v1",
})
_GATE4_VALIDATOR_FIELDS = ("binary_digest", "build_digest", "source_digest", "profile_inventory_digest")
_GATE4_VERIFIER_FIELDS = ("verifier_build_digest", "verifier_profile_digest")
_GATE4_REPLAY_LOCATORS = (
    ("expected_active_decomposition_head_locator", _GATE4_HEAD_SCHEMA),
    ("wheel_boundary_report_locator", None),
)
_GATE4_REPLAY_BYTES = (
    ("seam_raw_bytes", True), ("conductor_raw_bytes", True),
    ("adapter_raw_bytes", False), ("feature_flag_raw_bytes", False),
)
_GATE4_7B_SIDES = ("candidate", "reference")
# Callable / object-valued replay overrides that a JSON caller can never supply safely.
_GATE4_REPLAY_FORBIDDEN = ("canonical_handler", "legacy_projector", "cert_7b_project_native_request")
# JSON seam-parity replay: the worker builds the cases, the replay projector and the verified-store MCP handler itself.
_GATE4_REPLAY_SEAM = ("seam_cases_by_surface", "legacy_projections", "mcp_index_spec")


class _RegistryPinnedVerifier(P1SignatureVerifierPort):
    """Multi-key trust anchor: pins the registry snapshot digest and bounds every S15 timestamp by the registry."""

    def __init__(self, inner: P1SignatureVerifierPort, pinned_digest: str | None) -> None:
        if inner is None:
            raise ClosedValidationError("registry-pinned verifier: inner verifier required")
        if pinned_digest is not None:
            validate_sha256_prefixed(pinned_digest, field_name="key_registry_snapshot_digest")
        self._inner = inner
        self._pinned = pinned_digest

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        if not isinstance(envelope, Mapping) or type(envelope.get("$schema")) is not str:
            raise ClosedValidationError("verifier: expected envelope Mapping with $schema")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        reg_loc = integ.key_registry_snapshot_locator
        if self._pinned is not None and reg_loc.content_digest != self._pinned:
            raise ClosedValidationError("verifier: key registry snapshot digest does not match the pinned digest")
        reg_doc = _load_verified_registry(store, reg_loc)
        for ts_us in _gate4_envelope_ts_us(envelope):
            _check_registry_issued_before_envelope(reg_doc, ts_us)
            entry = _select_registry_entry(reg_doc, key_id=integ.key_id)
            _validate_registry_entry(entry, key_id=integ.key_id, schema_id=envelope["$schema"], env_ts_us=ts_us)
        self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)


def _gate4_ts_candidates(envelope: Mapping[str, Any]) -> list[tuple[str, object]]:
    """Every non-null issuance/action instant: the fixed list, any other top-level `*_at_utc` key, and nested 7B/collection instants."""
    names = list(_GATE4_TS_FIELDS)
    names += sorted(k for k in envelope if type(k) is str and k.endswith("_at_utc") and k not in names)
    found = [(f"envelope.{n}", envelope[n]) for n in names if n not in _GATE4_TS_EXCLUDED and envelope.get(n) is not None]
    for parent, child in _GATE4_NESTED_TS.get(envelope["$schema"], ()):
        sub = envelope.get(parent)
        if isinstance(sub, Mapping) and sub.get(child) is not None:
            found.append((f"envelope.{parent}.{child}", sub[child]))
    return found


def _gate4_envelope_ts_us(envelope: Mapping[str, Any]) -> list[int]:
    stamps = sorted({
        parse_timestamp_utc_micros(raw, field_name=label, allow_whole_seconds=True)
        for label, raw in _gate4_ts_candidates(envelope)
    })
    if not stamps and envelope["$schema"] not in _GATE4_TIMELESS_SCHEMAS:
        raise ClosedValidationError(f"verifier: signed envelope {envelope['$schema']} carries no recognized timestamp")
    return stamps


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


def _gate4_exact_mapping(raw: object, fields: tuple[str, ...], *, label: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ClosedValidationError(f"{label}: expected JSON object")
    missing = sorted(set(fields) - set(raw))
    unknown = sorted(str(k) for k in raw if k not in fields)
    if missing or unknown:
        raise ClosedValidationError(f"{label}: closed field set violated (missing={missing}, unknown={unknown})")
    return {name: raw[name] for name in fields}


def _gate4_validator_identity(raw: object, _bound: Mapping[str, Any]) -> ExpectedValidatorIdentity | None:
    if raw is None:
        return None
    fields = _gate4_exact_mapping(raw, _GATE4_VALIDATOR_FIELDS, label="expected_validator_identity")
    return ExpectedValidatorIdentity(**fields)


def _gate4_verifier_identity(raw: object, _bound: Mapping[str, Any]) -> ExpectedGate4VerifierIdentity | None:
    if raw is None:
        return None
    fields = _gate4_exact_mapping(raw, _GATE4_VERIFIER_FIELDS, label="expected_gate4_verifier_identity")
    return ExpectedGate4VerifierIdentity(**fields)


def _gate4_resolved_live_certification(raw: object, _bound: Mapping[str, Any]) -> ResolvedLiveCertificationState | None:
    if raw is None:
        return None
    names = tuple(f.name for f in dataclasses.fields(ResolvedLiveCertificationState))
    fields = _gate4_exact_mapping(raw, names, label="resolved_live_certification")
    for name in ("head_locator", "transition_locator", "certificate_locator"):
        fields[name] = _parse_locator(fields[name])
    return ResolvedLiveCertificationState(**fields)


def _gate4_runtime_ctx(raw: object, bound: Mapping[str, Any], *, label: str) -> McpRuntimeContext | None:
    """Clock bounds plus a store-verified delegation context; only the locator form is accepted (no caller-built context)."""
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ClosedValidationError(f"{label}: expected JSON object or null")
    if raw.get("delegation_context") is not None:
        raise ClosedValidationError(f"{label}.delegation_context: inline form forbidden; use delegation_context_locator")
    deleg, loc_raw = None, raw.get("delegation_context_locator")
    if loc_raw is not None:
        loc = _parse_locator(loc_raw, expected_type=IbviAdsDelegationContext.SCHEMA)
        env = IbviAdsDelegationContext.from_dict(bound["ro_store"].get_json_artifact(loc), require_signed=bound["require_signed"])
        deleg = project_delegation_envelope_to_mcp_context(env, locator=loc, require_signed=bound["require_signed"])
    rt = McpRuntimeContext(raw.get("clock_lower_utc"), raw.get("clock_upper_utc"), deleg)
    rt.validate_clock_bounds()
    return rt


def _gate4_seam_cases(raw: object, bound: Mapping[str, Any]) -> dict[str, tuple[SeamDualProjectionCase, ...]]:
    if not isinstance(raw, Mapping):
        raise ClosedValidationError("replay.seam_cases_by_surface: expected JSON object")
    cases: dict[str, tuple[SeamDualProjectionCase, ...]] = {}
    for surface_id, items in raw.items():
        if type(surface_id) is not str or not isinstance(items, list):
            raise ClosedValidationError("replay.seam_cases_by_surface: expected mapping of str -> JSON array")
        parsed = []
        for idx, item in enumerate(items):
            lbl = f"replay.seam_cases_by_surface[{surface_id!r}][{idx}]"
            if not isinstance(item, Mapping):
                raise ClosedValidationError(f"{lbl}: expected object")
            wire = _decode_bytes_input(item, "mcp_wire_request", required=True, label=lbl)
            rt = _gate4_runtime_ctx(item.get("mcp_runtime_context"), bound, label=f"{lbl}.mcp_runtime_context")
            parsed.append(SeamDualProjectionCase(
                item.get("case_id"), item.get("surface_id"), wire, rt, item.get("legacy_input_payload", {})))
        cases[surface_id] = tuple(parsed)
    return cases


def _gate4_legacy_projector(raw: object) -> ReplaySeamLegacyProjector:
    if not isinstance(raw, list):
        raise ClosedValidationError("replay.legacy_projections: expected JSON array")
    proj: dict[tuple[str, str, str], Mapping[str, Any]] = {}
    for idx, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise ClosedValidationError(f"replay.legacy_projections[{idx}]: expected JSON object")
        key = (entry.get("surface_id"), entry.get("mapping_contract_ref"), entry.get("case_id"))
        if key in proj:
            raise ClosedValidationError(f"replay.legacy_projections[{idx}]: duplicate key {key!r}")
        proj[key] = entry.get("wire")
    return ReplaySeamLegacyProjector(proj)


def _gate4_scope_inventories(raw: object) -> dict[tuple[str, str, str], tuple[ArtifactLocator, ...]]:
    if not isinstance(raw, list):
        raise ClosedValidationError("replay.mcp_index_spec.scope_inventory_locators: expected JSON array")
    out: dict[tuple[str, str, str], tuple[ArtifactLocator, ...]] = {}
    for idx, item in enumerate(raw):
        lbl = f"replay.mcp_index_spec.scope_inventory_locators[{idx}]"
        if not isinstance(item, Mapping):
            raise ClosedValidationError(f"{lbl}: expected JSON object")
        key = (item.get("tenant_ref"), item.get("binding_ref"), item.get("resource_scope_ref"))
        if not all(type(x) is str and x for x in key) or key in out:
            raise ClosedValidationError(f"{lbl}: invalid or duplicate scope refs")
        out[key] = _parse_locators(item.get("inventory_locators"), expected_type=ExpectedResourceInventory.SCHEMA,
                                   label=f"{lbl}.inventory_locators")
    return out


def _gate4_json_list(raw: object, label: str) -> list[Mapping[str, Any]]:
    if not isinstance(raw, list) or not all(isinstance(item, Mapping) for item in raw):
        raise ClosedValidationError(f"replay.mcp_index_spec.{label}: expected JSON array of objects")
    return raw


def _gate4_findings_entry(item: Mapping[str, Any], idx: int) -> tuple[Any, ...]:
    eval_raw = item.get("eval_spec")
    if isinstance(eval_raw, Mapping) and eval_raw.get("$schema") == ArtifactLocator.SCHEMA:
        eval_spec: Any = _parse_locator(eval_raw, expected_type=ReportExecution.SCHEMA)
    else:
        eval_spec = CanonicalReportInput.from_dict(eval_raw)
    return (
        _parse_locator(item.get("dataset_snapshot_locator"), expected_type=DatasetSnapshot.SCHEMA),
        item.get("tenant_ref"), item.get("binding_ref"), item.get("resource_scope_ref"),
        _parse_locator(item.get("analysis_execution_locator"), expected_type=AnalysisExecution.SCHEMA),
        _parse_locator(item.get("certification_record_locator"), expected_type="smart_ads/certification_record/v1"),
        _parse_locators(item.get("finding_locators"), expected_type=Finding.SCHEMA, label=f"findings_entries[{idx}].finding_locators"),
        eval_spec,
    )


def _gate4_summary_entry(item: Mapping[str, Any]) -> tuple[Any, ...]:
    return (
        _parse_locator(item.get("dataset_snapshot_locator"), expected_type=DatasetSnapshot.SCHEMA),
        item.get("tenant_ref"), item.get("binding_ref"), item.get("resource_scope_ref"),
        item.get("cadence"), item.get("period_start_date"), item.get("period_end_date"),
        _parse_locator(item.get("report_execution_locator"), expected_type=ReportExecution.SCHEMA),
    )


def _gate4_canonical_handler(raw: object, bound: Mapping[str, Any]) -> VerifiedStoreMcpReadHandler:
    """Eagerly verified read index over the worker's read-only store, mirroring the PR 5 seam-parity worker."""
    if not isinstance(raw, Mapping):
        raise ClosedValidationError("replay.mcp_index_spec: expected JSON object")
    findings = _gate4_json_list(raw.get("findings_entries", []), "findings_entries")
    summaries = _gate4_json_list(raw.get("summary_report_entries", []), "summary_report_entries")
    index = McpVerifiedReadIndex.build(
        _parse_locator(raw.get("active_dataset_snapshot_locator"), expected_type=DatasetSnapshot.SCHEMA),
        _parse_locator(raw.get("registry_snapshot_locator"), expected_type=PrivateRegistrySnapshot.SCHEMA),
        _gate4_scope_inventories(raw.get("scope_inventory_locators")),
        tuple(_gate4_findings_entry(item, idx) for idx, item in enumerate(findings)),
        tuple(_gate4_summary_entry(item) for item in summaries),
        store=bound["ro_store"], parquet_codec=bound["parquet_codec"],
        signature_verifier=bound["verifier"], require_signed=bound["require_signed"],
    )
    return VerifiedStoreMcpReadHandler(index)


def _gate4_seam_replay(raw: Mapping[str, Any], bound: Mapping[str, Any]) -> dict[str, Any]:
    """All three seam keys or none: a partial seam replay would silently fall back to the stored record."""
    present = [k for k in _GATE4_REPLAY_SEAM if raw.get(k) is not None]
    if not present:
        return {}
    if len(present) != len(_GATE4_REPLAY_SEAM):
        raise ClosedValidationError(f"replay: seam parity replay needs all of {list(_GATE4_REPLAY_SEAM)} (got {present})")
    return {
        "seam_cases_by_surface": _gate4_seam_cases(raw["seam_cases_by_surface"], bound),
        "canonical_handler": _gate4_canonical_handler(raw["mcp_index_spec"], bound),
        "legacy_projector": _gate4_legacy_projector(raw["legacy_projections"]),
    }


def _gate4_tolerance_profiles(raw: object) -> dict[str, dict[str, Any]] | None:
    """Strict `metric -> profile object` map; each profile is re-verified against the store by the S15 verifier."""
    if raw is None:
        return None
    if not isinstance(raw, Mapping) or not all(type(k) is str and isinstance(v, Mapping) for k, v in raw.items()):
        raise ClosedValidationError("replay.cert_7b_tolerance_profiles: expected JSON object of str -> JSON object")
    return {metric: dict(profile) for metric, profile in raw.items()}


def _gate4_algorithm_digests(raw: object) -> dict[str, str] | None:
    """Strict `{"candidate": sha256, "reference": sha256}` pins for the packaged native-to-canonical 7B projector."""
    if raw is None:
        return None
    label = "replay.cert_7b_algorithm_digests"
    if not isinstance(raw, Mapping) or set(raw) != set(_GATE4_7B_SIDES):
        raise ClosedValidationError(f"{label}: expected exactly {{'candidate', 'reference'}}")
    for side in _GATE4_7B_SIDES:
        if type(raw[side]) is not str:
            raise ClosedValidationError(f"{label}[{side!r}]: expected str")
        validate_sha256_prefixed(raw[side], field_name=f"{label}[{side!r}]")
    return {side: raw[side] for side in _GATE4_7B_SIDES}


def _gate4_replay_allowed_keys() -> frozenset[str]:
    keys = {name for name, _ in _GATE4_REPLAY_LOCATORS} | {"routing_analyzer", *_GATE4_REPLAY_SEAM}
    keys |= {"cert_7b_tolerance_profiles", "cert_7b_algorithm_digests"}
    for base_key, _ in _GATE4_REPLAY_BYTES:
        keys |= {f"{base_key}_b64", f"{base_key}_utf8"}
    return frozenset(keys)


def _gate4_replay(raw: object, bound: Mapping[str, Any]) -> ManifestReplayInputs:
    """Closed JSON -> `ManifestReplayInputs`; the AST analyzer, seam handler and projector are always worker-built."""
    if not isinstance(raw, Mapping):
        raise ClosedValidationError("replay: expected JSON object")
    forbidden = sorted(k for k in raw if k in _GATE4_REPLAY_FORBIDDEN)
    if forbidden:
        raise ClosedValidationError(f"replay: non-JSON callable overrides forbidden: {forbidden}")
    unknown = sorted(str(k) for k in raw if k not in _gate4_replay_allowed_keys())
    if unknown:
        raise ClosedValidationError(f"replay: unknown fields {unknown}")
    if raw.get("routing_analyzer") is not None:
        raise ClosedValidationError("replay.routing_analyzer: caller override forbidden (worker-owned AST analyzer)")
    kwargs: dict[str, Any] = {}
    for name, expected_type in _GATE4_REPLAY_LOCATORS:
        if name not in raw:
            raise ClosedValidationError(f"replay: missing {name}")
        kwargs[name] = _parse_locator(raw[name], expected_type=expected_type)
    for base_key, required in _GATE4_REPLAY_BYTES:
        kwargs[base_key] = _decode_bytes_input(raw, base_key, required=required, label="replay")
    kwargs["cert_7b_tolerance_profiles"] = _gate4_tolerance_profiles(raw.get("cert_7b_tolerance_profiles"))
    kwargs["cert_7b_algorithm_digests"] = _gate4_algorithm_digests(raw.get("cert_7b_algorithm_digests"))
    kwargs.update(_gate4_seam_replay(raw, bound))
    return ManifestReplayInputs(routing_analyzer=Cpython312AstConsumerRoutingAnalyzer(), **kwargs)


_GATE4_SPECIAL_PARSERS = {
    "replay": _gate4_replay,
    "expected_validator_identity": _gate4_validator_identity,
    "expected_gate4_verifier_identity": _gate4_verifier_identity,
    "resolved_live_certification": _gate4_resolved_live_certification,
}


def _gate4_coerce_value(value: object, *, require_signed: bool) -> object:
    if isinstance(value, Mapping):
        schema_id = value.get("$schema")
        if schema_id == _GATE4_LOCATOR_SCHEMA:
            return _parse_locator(value)
        if schema_id == ClockAttestation.SCHEMA:
            return ClockAttestation.from_dict(value, require_signed=require_signed)
        return {k: _gate4_coerce_value(v, require_signed=require_signed) for k, v in value.items()}
    if isinstance(value, list):
        return tuple(_gate4_coerce_value(v, require_signed=require_signed) for v in value)
    return value


def _gate4_split_params(raw: Mapping[str, Any]) -> tuple[dict[str, Any], str | None, bool]:
    """Separate the CLI-attached trust settings from the caller params and reject every reserved name."""
    params = dict(raw)
    digest = params.pop(_GATE4_CLI_DIGEST, None)
    cli_unpinned = params.pop(_GATE4_CLI_UNPINNED, False)
    if type(cli_unpinned) is not bool:
        raise ClosedValidationError(f"{_GATE4_CLI_UNPINNED}: expected bool")
    if digest is not None:
        validate_sha256_prefixed(digest, field_name=_GATE4_CLI_DIGEST)
    clash = sorted(k for k in params if k in _GATE4_INJECTED_NAMES)
    if clash:
        raise ClosedValidationError(f"params: worker-injected names forbidden: {clash}")
    owned = sorted(k for k in params if k.startswith("_cli_") or k == "allow_unpinned")
    if owned:
        raise ClosedValidationError(f"params: CLI-owned names forbidden: {owned}")
    return params, digest, cli_unpinned


def _gate4_trust(ctx: Mapping[str, Any], digest: str | None, allow_unpinned: bool) -> dict[str, Any]:
    """Build the (possibly registry-pinned) verifier; signed mode needs the digest unless explicitly unpinned."""
    if not ctx["require_signed"]:
        if digest is not None:
            raise ClosedValidationError("key_registry_snapshot_digest: contradicts unsigned mode (digest would be ignored)")
        return {"verifier": ctx["verifier"], "pinned": False}
    if digest is None and not allow_unpinned:
        raise ClosedValidationError("key_registry_snapshot_digest: required when signed (or pass allow_unpinned)")
    return {"verifier": _RegistryPinnedVerifier(ctx["verifier"], digest), "pinned": digest is not None}


def _gate4_bind_parameter(
    name: str, param: inspect.Parameter, params: Mapping[str, Any], bound: Mapping[str, Any]
) -> tuple[bool, object]:
    if name in ("allow_unpinned", "require_signed", "parquet_codec"):
        return True, bound[name]
    if name == "store":
        return True, bound["ro_store"]
    if name in ("signature_verifier", "step2_signature_verifier"):
        return True, bound["verifier"]
    if name in _GATE4_SPECIAL_PARSERS and name in params:
        return True, _GATE4_SPECIAL_PARSERS[name](params[name], bound)
    if name in params:
        return True, _gate4_coerce_value(params[name], require_signed=bound["require_signed"])
    if param.default is inspect.Parameter.empty:
        raise ClosedValidationError(f"params: missing required argument {name!r}")
    return False, None


def _gate4_bind_kwargs(fn: Callable[..., Any], params: Mapping[str, Any], bound: Mapping[str, Any]) -> dict[str, Any]:
    bindable = [
        (name, param)
        for name, param in inspect.signature(fn).parameters.items()
        if param.kind not in (param.VAR_POSITIONAL, param.VAR_KEYWORD)
    ]
    known = {name for name, _ in bindable if name not in _GATE4_INJECTED_NAMES and name != "allow_unpinned"}
    unknown = sorted(k for k in params if k not in known)
    if unknown:
        raise ClosedValidationError(f"params: unknown arguments for {fn.__name__}: {unknown}")
    kwargs: dict[str, Any] = {}
    for name, param in bindable:
        is_bound, value = _gate4_bind_parameter(name, param, params, bound)
        if is_bound:
            kwargs[name] = value
    return kwargs


def _gate4_jsonable(obj: object) -> object:
    if obj is None or type(obj) in (bool, int, str):
        return obj
    if type(obj) is bytes:
        return base64.b64encode(obj).decode("ascii")
    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        return _gate4_jsonable(to_dict())
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _gate4_jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, Mapping):
        return {str(k): _gate4_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_gate4_jsonable(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted(_gate4_jsonable(v) for v in obj)
    raise ClosedValidationError(f"verifier result not JSON-serializable: {type(obj).__name__}")


def _gate4_run_verifier(fn: Callable[..., Any], name: str, ctx: Mapping[str, Any]) -> dict[str, Any]:
    params, digest, allow_unpinned = _gate4_split_params(ctx["params"])
    trust = _gate4_trust(ctx, digest, allow_unpinned)
    require_signed = ctx["require_signed"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=trust["verifier"], require_signed=require_signed)
    bound = {
        "ro_store": ro_store, "verifier": trust["verifier"], "require_signed": require_signed,
        "allow_unpinned": allow_unpinned, "parquet_codec": StdlibParquetLandingCodec(),
    }
    result = fn(**_gate4_bind_kwargs(fn, params, bound))
    return {
        "status": "PASS",
        "verified": name,
        "require_signed": require_signed,
        "registry_pinned": trust["pinned"],
        # MAJOR-2: `--allow-unpinned` relaxes the role / identity / clock pins even when the registry digest is pinned.
        "roles_and_identities_pinned": bool(require_signed and not allow_unpinned),
        "pinned_registry_digest": digest if trust["pinned"] else None,
        "allow_unpinned": allow_unpinned,
        "result": _gate4_jsonable(result),
        "smart_ads_file": str(Path(smart_ads.__file__).resolve()),
    }


def _op_verify_manifest_validation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_manifest_validation_record, "manifest_validation_record", ctx)


def _op_verify_readiness_attestation(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_readiness_attestation, "readiness_attestation", ctx)


def _op_verify_gate4_verification(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_gate4_verification_record, "gate4_verification_record", ctx)


def _op_verify_cutover_execution(ctx: Mapping[str, Any]) -> dict[str, Any]:
    return _gate4_run_verifier(verify_cutover_execution_result, "cutover_execution_result", ctx)


GATE4_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        "verify_manifest_validation": _op_verify_manifest_validation,
        "verify_readiness_attestation": _op_verify_readiness_attestation,
        "verify_gate4_verification": _op_verify_gate4_verification,
        "verify_cutover_execution": _op_verify_cutover_execution,
    }
)

if __name__ == "__main__":
    raise SystemExit(_run_worker_main(GATE4_ACTION_HANDLERS))
'''
