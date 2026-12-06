"""Embedded PR 4 worker action handlers executed inside the isolated `--wheel` subprocess."""
from __future__ import annotations

from typing import Final

WORKER_PR4_OPS_SOURCE: Final[str] = r'''from smart_ads.adapters.duckdb.cli_engine import CliDuckDbBinaryAdapter
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.analytics.certification import AttestedCertificationInput
from smart_ads.analytics.formulas import CertificationInput, DerivedCertificationStatus
from smart_ads.analytics.policy import AnalysisPolicy, EvaluationScope
from smart_ads.analytics.replay_bundle import AnalysisReplayInputBundle
from smart_ads.analytics.results import AnalysisExecution
from smart_ads.application.curation_pipeline import (
    publish_dataset_snapshot,
    verify_dataset_snapshot,
)
from smart_ads.application.duckdb_execution import (
    execute_analysis_replay_bundle,
    execute_certified_report,
)
from smart_ads.application.retention_service import (
    compute_retention_reachability_graph,
    head_pinned_object_refs,
    verify_retention_release_proof,
    verify_retention_root,
    verify_retention_root_admission_proof,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance
from smart_ads.contracts.retention import (
    RetentionReleaseProof,
    RetentionRoot,
    RetentionRootAdmissionProof,
    RetentionRootSetHead,
)
from smart_ads.contracts.schemas import AnalyticsLandingRow
from smart_ads.domain.catalog import (
    DatasetCatalogCutReceipt,
    DatasetSnapshot,
    GenerationManifest,
)
from smart_ads.domain.curation import CurationExecution
from smart_ads.contracts.scalars import parse_timestamp_utc_micros
from smart_ads.domain.registry import ExpectedResourceInventory


def _op_publish_dataset_snapshot(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    _assert_unsigned_params_integrities(params)
    integ = _parse_optional_unsigned_integrity(params.get("integrity"), label="params.integrity")
    cut_loc = _parse_locator(params.get("cut_receipt_locator"), expected_type=DatasetCatalogCutReceipt.SCHEMA)
    snap_id = params.get("snapshot_id")
    created_at = params.get("created_at")
    if type(snap_id) is not str or type(created_at) is not str:
        raise ClosedValidationError("publish_dataset_snapshot: snapshot_id and created_at must be str")
    snap, snap_loc = publish_dataset_snapshot(
        snapshot_id=snap_id,
        created_at=created_at,
        cut_receipt_locator=cut_loc,
        store=ctx["store"],
        parquet_codec=StdlibParquetLandingCodec(),
        integrity=integ,
    )
    return {"status": "PASS", "envelope": snap.to_dict(), "locator": snap_loc.to_dict()}


def _op_verify_dataset_snapshot(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    raw_in = params.get("input")
    if not isinstance(raw_in, Mapping):
        raise ClosedValidationError("verify_dataset_snapshot: params.input must be JSON object")
    require_signed = ctx["require_signed"]
    verifier = ctx["verifier"]
    ro_store = ReadOnlyGuardStore(ctx["store"], verifier=verifier, require_signed=require_signed)
    snap = DatasetSnapshot.from_dict(raw_in, require_signed=require_signed)
    is_signed = snap.integrity is not None and snap.integrity.is_signed
    if verifier is not None and (require_signed or is_signed):
        verifier.verify_p1_envelope_signature(
            envelope=raw_in, domain_prefix=DatasetSnapshot.P1_DOMAIN_PREFIX, store=ro_store
        )
    verified = verify_dataset_snapshot(
        snap,
        store=ro_store,
        parquet_codec=StdlibParquetLandingCodec(),
        require_signed=require_signed,
    )
    return {
        "status": "PASS",
        "snapshot_digest": verified.snapshot_digest,
        "locator": verified.locator().to_dict(),
    }


def _parse_result_integrities(raw: object) -> dict[str, P1Integrity] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ClosedValidationError("params.result_integrities: expected Mapping")
    out: dict[str, P1Integrity] = {}
    for k, v in raw.items():
        if type(k) is not str:
            raise ClosedValidationError("params.result_integrities: keys must be str")
        parsed = _parse_optional_unsigned_integrity(v, label=f"result_integrities[{k}]")
        if parsed is None:
            raise ClosedValidationError(f"result_integrities[{k}]: integrity must not be null")
        out[k] = parsed
    return out


def _op_execute_analysis_replay(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    _assert_unsigned_params_integrities(params)
    duckdb_timeout = ctx.get("duckdb_timeout", 30)
    if type(duckdb_timeout) is not int or not (1 <= duckdb_timeout <= 300):
        raise ClosedValidationError("duckdb_timeout: expected integer in [1, 300]")
    bundle_loc = _parse_locator(params.get("bundle_locator"), expected_type=AnalysisReplayInputBundle.SCHEMA)
    exec_int = _parse_optional_unsigned_integrity(
        params.get("execution_integrity"), label="params.execution_integrity"
    )
    res_ints = _parse_result_integrities(params.get("result_integrities"))
    execution, exec_loc, result_pairs = execute_analysis_replay_bundle(
        bundle_locator=bundle_loc,
        store=ctx["store"],
        parquet_codec=StdlibParquetLandingCodec(),
        duckdb_engine=CliDuckDbBinaryAdapter(timeout_seconds=duckdb_timeout),
        result_integrities=res_ints,
        execution_integrity=exec_int,
        signature_verifier=ctx["verifier"],
        require_signed_inputs=ctx["require_signed"],
    )
    return {
        "status": "PASS",
        "execution_locator": exec_loc.to_dict(),
        "execution": execution.to_dict(),
        "results": [
            {"result_key": res.result_key, "locator": r_loc.to_dict(), "envelope": res.to_dict()}
            for res, r_loc in result_pairs
        ],
    }


def _parse_report_integrities(
    params: Mapping[str, Any],
) -> tuple[tuple[P1Integrity, ...] | None, P1Integrity | None, P1Integrity | None]:
    _assert_unsigned_params_integrities(params)
    cert_int = _parse_optional_unsigned_integrity(
        params.get("certification_integrity"), label="params.certification_integrity"
    )
    rep_int = _parse_optional_unsigned_integrity(
        params.get("report_integrity"), label="params.report_integrity"
    )
    raw_f = params.get("finding_integrities")
    if raw_f is None:
        return None, cert_int, rep_int
    if not isinstance(raw_f, list):
        raise ClosedValidationError("params.finding_integrities: expected JSON array")
    parsed_f: list[P1Integrity] = []
    for idx, item in enumerate(raw_f):
        val = _parse_optional_unsigned_integrity(item, label=f"finding_integrities[{idx}]")
        if val is None:
            raise ClosedValidationError(f"finding_integrities[{idx}]: must not be null")
        parsed_f.append(val)
    return tuple(parsed_f), cert_int, rep_int


def _parse_evaluation_context(raw: object, *, require_signed: bool) -> EvaluationContext:
    if not isinstance(raw, Mapping):
        raise ClosedValidationError("params.evaluation_context: expected JSON object")
    raw_scope = raw.get("scope")
    scope_keys = {"tenant_ref", "resource_scope_ref", "resource_level", "ad_platform_ref", "currency"}
    if not isinstance(raw_scope, Mapping) or set(raw_scope.keys()) != scope_keys:
        raise ClosedValidationError("evaluation_context.scope: invalid scope keys")
    scope = EvaluationScope(
        raw_scope["tenant_ref"],
        raw_scope["resource_scope_ref"],
        raw_scope["resource_level"],
        raw_scope["ad_platform_ref"],
        raw_scope["currency"],
    )
    policy = AnalysisPolicy.from_dict(raw.get("policy"), require_signed=require_signed)
    inv = ExpectedResourceInventory.from_dict(raw.get("inventory"), require_signed=require_signed)
    raw_hist = raw.get("restatement_history", [])
    if not isinstance(raw_hist, list):
        raise ClosedValidationError("evaluation_context.restatement_history: expected JSON array")
    history = tuple(AnalyticsLandingRow.from_dict(item) for item in raw_hist)
    return EvaluationContext(
        policy=policy,
        scope=scope,
        evaluation_instant_utc=raw.get("evaluation_instant_utc"),
        window_end_date=raw.get("window_end_date"),
        curation_restatement_lookback_days=raw.get("curation_restatement_lookback_days"),
        curation_anchor_date=raw.get("curation_anchor_date"),
        inventory=inv,
        metrics_result_key=raw.get("metrics_result_key"),
        restatement_history=history,
    )


def _parse_attested_inputs(raw: object) -> tuple[AttestedCertificationInput, ...]:
    if not isinstance(raw, list) or not raw:
        raise ClosedValidationError("params.attested_certification_inputs: expected non-empty array")
    out: list[AttestedCertificationInput] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, Mapping) or set(item.keys()) != {"certification_input", "independently_validated"}:
            raise ClosedValidationError(f"attested_certification_inputs[{idx}]: invalid keys")
        ci = item["certification_input"]
        if not isinstance(ci, Mapping) or set(ci.keys()) != {"status", "origin"}:
            raise ClosedValidationError(f"attested_certification_inputs[{idx}].certification_input: invalid keys")
        cert_in = CertificationInput(DerivedCertificationStatus.from_wire(ci["status"]), ci["origin"])
        out.append(AttestedCertificationInput(cert_in, item["independently_validated"]))
    return tuple(out)


def _op_execute_certified_report(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    f_ints, cert_int, rep_int = _parse_report_integrities(params)
    req_signed = ctx["require_signed"]
    eval_ctx = _parse_evaluation_context(params.get("evaluation_context"), require_signed=req_signed)
    attested = _parse_attested_inputs(params.get("attested_certification_inputs"))
    render_id = AlgorithmProvenanceIdentity.from_dict(params.get("render_algorithm_identity"))
    hist_locs = _parse_locators(
        params.get("restatement_history_generation_locators", []),
        expected_type=GenerationManifest.SCHEMA,
        label="restatement_history_generation_locators",
    )
    report, rep_loc, cert_rec, cert_loc, finding_pairs = execute_certified_report(
        report_id=params.get("report_id"),
        executed_at_utc=params.get("executed_at_utc"),
        bundle_locator=_parse_locator(params.get("bundle_locator"), expected_type=AnalysisReplayInputBundle.SCHEMA),
        execution_locator=_parse_locator(params.get("execution_locator"), expected_type=AnalysisExecution.SCHEMA),
        evaluation_context=eval_ctx,
        expected_resource_inventory_locator=_parse_locator(params.get("expected_resource_inventory_locator"), expected_type=ExpectedResourceInventory.SCHEMA),
        curation_execution_locator=_parse_locator(params.get("curation_execution_locator"), expected_type=CurationExecution.SCHEMA),
        restatement_history_generation_locators=hist_locs,
        attested_certification_inputs=attested,
        report_template_provenance_locator=_parse_locator(params.get("report_template_provenance_locator"), expected_type=GitArtifactProvenance.SCHEMA),
        render_algorithm_identity=render_id,
        store=ctx["store"],
        parquet_codec=StdlibParquetLandingCodec(),
        finding_integrities=f_ints,
        certification_integrity=cert_int,
        report_integrity=rep_int,
        signature_verifier=ctx["verifier"],
        require_signed_inputs=req_signed,
    )
    return {
        "status": "PASS",
        "report_locator": rep_loc.to_dict(),
        "report": report.to_dict(),
        "certification_locator": cert_loc.to_dict(),
        "certification_record": cert_rec.to_dict(),
        "findings": [
            {"finding_key": f.finding_key, "locator": fl.to_dict(), "envelope": f.to_dict()}
            for f, fl in finding_pairs
        ],
    }


def _load_and_verify_retention_obj(
    raw: object,
    *,
    cls: Any,
    ro_store: ReadOnlyGuardStore,
    verifier: P1SignatureVerifierPort | None,
    require_signed: bool,
    label: str,
) -> Any:
    if isinstance(raw, Mapping) and raw.get("$schema") == cls.SCHEMA:
        raw_env = dict(raw)
    else:
        loc = _parse_locator(raw, expected_type=cls.SCHEMA)
        raw_env = ro_store.get_json_artifact(loc)
    parsed = cls.from_dict(raw_env, require_signed=require_signed)
    is_signed = parsed.integrity is not None and parsed.integrity.is_signed
    if verifier is not None and (require_signed or is_signed):
        verifier.verify_p1_envelope_signature(
            envelope=raw_env, domain_prefix=cls.P1_DOMAIN_PREFIX, store=ro_store
        )
    if parsed is None:
        raise ClosedValidationError(f"{label}: failed to parse")
    return parsed


def _verify_retention_proofs_mode(
    params: Mapping[str, Any],
    *,
    ro_store: ReadOnlyGuardStore,
    codec: StdlibParquetLandingCodec,
    verifier: P1SignatureVerifierPort | None,
    require_signed: bool,
) -> dict[str, Any]:
    raw_adm = params.get("admission_proofs", [])
    raw_rel = params.get("release_proofs", [])
    if not isinstance(raw_adm, list) or not isinstance(raw_rel, list):
        raise ClosedValidationError("verify_proofs: admission_proofs and release_proofs must be arrays")
    if not raw_adm and not raw_rel:
        raise ClosedValidationError("verify_proofs: at least one admission or release proof required")
    adm_locs: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_adm):
        proof = _load_and_verify_retention_obj(
            item, cls=RetentionRootAdmissionProof, ro_store=ro_store,
            verifier=verifier, require_signed=require_signed, label=f"admission_proofs[{idx}]",
        )
        verified = verify_retention_root_admission_proof(
            proof, store=ro_store, parquet_codec=codec, require_signed=require_signed
        )
        adm_locs.append(verified.locator().to_dict())
    rel_locs: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_rel):
        proof = _load_and_verify_retention_obj(
            item, cls=RetentionReleaseProof, ro_store=ro_store,
            verifier=verifier, require_signed=require_signed, label=f"release_proofs[{idx}]",
        )
        verified = verify_retention_release_proof(
            proof, store=ro_store, parquet_codec=codec, require_signed=require_signed
        )
        rel_locs.append(verified.locator().to_dict())
    return {
        "status": "PASS",
        "mode": "verify_proofs",
        "verified_admission_proof_locators": adm_locs,
        "verified_release_proof_locators": rel_locs,
    }


_INC_CP_SCHEMA, _INC_CP_PREFIX = "smart_ads/incident_event_stream_checkpoint/v1", "SMART-ADS:INCIDENT-EVENT-STREAM-CHECKPOINT:V1\n"
_KEY_REG_DOMAIN, _KEY_STATE_DOMAIN, _KEY_HEAD_DOMAIN = "SMART-ADS:KEY-REGISTRY:V1\n", "SMART-ADS:CURRENT-KEY-STATE:V1\n", "SMART-ADS:CURRENT-KEY-HEAD:V1\n"
_KEY_STATE_SCHEMA, _KEY_STATE_HEAD_SCHEMA = "smart_ads/current_key_state/v1", "smart_ads/current_key_state_head/v1"
_KEY_HEAD_KEYS = frozenset("$schema trust_anchor_id cell_id issued_at_utc valid_until_utc maximum_age_seconds epoch current_state_locator current_state_digest predecessor_head_locator predecessor_head_digest integrity".split())
_KEY_STATE_KEYS = frozenset("$schema trust_anchor_id cell_id issued_at_utc valid_until_utc maximum_age_seconds epoch registry_locator predecessor_state_locator key_states integrity".split())
_IMMUTABLE_KEY_FIELDS = ("public_key_base64", "public_key_sha256", "principal", "tenant", "role", "validity")
_LIFECYCLE_NEXT = {"active": frozenset({"active", "revoked", "expired"}), "revoked": frozenset({"revoked"}), "expired": frozenset({"expired"})}


def _raw_ret_doc(raw_store: CellObjectStorePort, loc: ArtifactLocator) -> dict[str, Any]:
    doc = raw_store.get_json_artifact(loc)
    if not isinstance(doc, Mapping) or doc.get("$schema") != loc.artifact_type or ArtifactLocator.for_canonical_bytes(loc.artifact_type, canonicalize_jcs(doc)) != loc: raise ClosedValidationError(f"{loc.artifact_type}: digest or $schema mismatch")
    return dict(doc)
def _verify_anchor_reg_doc(reg_doc: Mapping[str, Any], timeout: int) -> tuple[str, str, bytes, Mapping[str, Any]]:
    aid, ep, ri = reg_doc.get("trust_anchor_id"), reg_doc.get("epoch"), reg_doc.get("integrity")
    if type(aid) is not str or not aid.strip() or type(ep) is not int or ep < 1 or not isinstance(ri, Mapping) or set(ri.keys()) != {"key_id", "key_registry_snapshot_locator", "content_digest", "signature_base64"} or ri.get("key_registry_snapshot_locator") is not None or ri.get("content_digest") != p1_content_digest(reg_doc):
        raise ClosedValidationError("verifier: pinned registry integrity invalid")
    key_id = validate_ed25519_key_id(ri.get("key_id"), field_name="registry.integrity.key_id"); anchor = _select_registry_entry(reg_doc, key_id=key_id)
    if anchor.get("role") != "trust_anchor": raise ClosedValidationError(f"verifier: registry signer role {anchor.get('role')!r} != 'trust_anchor'")
    if not isinstance(al := anchor.get("allowed_actions"), list) or not any(isinstance(i, Mapping) and i.get("schema") == _KEY_REGISTRY_SCHEMA and i.get("action") == "registry_issue" for i in al):
        raise ClosedValidationError("verifier: registry signer lacks registry_issue grant")
    raw32 = _validate_registry_entry(anchor, key_id=key_id, schema_id=_KEY_REGISTRY_SCHEMA, env_ts_us=parse_timestamp_utc_micros(reg_doc.get("issued_at_utc"), field_name="registry.issued_at_utc", allow_whole_seconds=True))
    _verify_openssl_ed25519(raw32, p1_signing_message(reg_doc, _KEY_REG_DOMAIN), decode_strict_base64(ri.get("signature_base64"), field_name="registry.integrity.signature_base64", expected_len=64), timeout=timeout)
    return aid, key_id, raw32, anchor["validity"]
def _load_anchor_hist_reg(raw_store: CellObjectStorePort, r_loc: ArtifactLocator, anchor: tuple[str, str, bytes, Mapping[str, Any]], timeout: int) -> tuple[str, dict[str, Any]]:
    aid, akid, araw, aval = anchor; h_reg = _raw_ret_doc(raw_store, r_loc); ri = h_reg.get("integrity")
    if h_reg.get("trust_anchor_id") != aid or type(h_reg.get("epoch")) is not int or h_reg["epoch"] < 1 or not isinstance(ri, Mapping) or set(ri.keys()) != {"key_id", "key_registry_snapshot_locator", "content_digest", "signature_base64"} or ri.get("key_registry_snapshot_locator") is not None or ri.get("content_digest") != p1_content_digest(h_reg):
        raise ClosedValidationError("key_authorization_registry: invalid historical registry anchor or integrity")
    if ri.get("key_id") != akid: raise ClosedValidationError("key_authorization_registry: historical snapshot signed by foreign trust anchor")
    _verify_openssl_ed25519(araw, p1_signing_message(h_reg, _KEY_REG_DOMAIN), decode_strict_base64(ri.get("signature_base64"), field_name="registry.integrity.signature_base64", expected_len=64), timeout=timeout)
    _validate_entry_validity(aval, env_ts_us=parse_timestamp_utc_micros(h_reg.get("issued_at_utc"), field_name="hist.issued_at_utc", allow_whole_seconds=True))
    return r_loc.content_digest, h_reg
def _verify_ret_lineage_pair(older: Mapping[str, Any], newer: Mapping[str, Any]) -> None:
    if older["epoch"] + 1 != newer["epoch"] or parse_timestamp_utc_micros(older["issued_at_utc"], field_name="older.issued_at_utc", allow_whole_seconds=True) > parse_timestamp_utc_micros(newer["issued_at_utc"], field_name="newer.issued_at_utc", allow_whole_seconds=True):
        raise ClosedValidationError("key_authorization_registry: lineage epochs must be consecutive without timestamp regression")
    oe, ne = older.get("entries"), newer.get("entries")
    if not isinstance(oe, list) or not isinstance(ne, list): raise ClosedValidationError("key_authorization_registry: lineage requires entries lists")
    bo, bn = {e["key_id"]: e for e in oe if isinstance(e, Mapping) and type(e.get("key_id")) is str}, {e["key_id"]: e for e in ne if isinstance(e, Mapping) and type(e.get("key_id")) is str}
    if len(bo) != len(oe) or len(bn) != len(ne): raise ClosedValidationError("key_authorization_registry: duplicate key_id in registry lineage")
    for kid, old_e in bo.items():
        if kid not in bn or any(bn[kid].get(f) != old_e.get(f) for f in _IMMUTABLE_KEY_FIELDS) or bn[kid].get("lifecycle_state") not in _LIFECYCLE_NEXT.get(str(old_e.get("lifecycle_state")), ()):
            raise ClosedValidationError(f"key_authorization_registry: invalid lineage transition for {kid!r}")
def _verify_ret_key_node(obj: Mapping[str, Any], keys: frozenset[str], sid: str, dom: str, act: str, reg: Mapping[str, Any], r_loc: ArtifactLocator, anchor: tuple[str, str, bytes, Mapping[str, Any]], timeout: int) -> None:
    aid, akid, araw, _ = anchor
    if not isinstance(obj, Mapping) or set(obj.keys()) != keys or obj.get("$schema") != sid or obj.get("trust_anchor_id") != aid: raise ClosedValidationError(f"{sid}: invalid structure or trust_anchor_id")
    integ = P1Integrity.from_dict(obj.get("integrity"), require_signed=True)
    if integ.content_digest != p1_content_digest(obj) or canonicalize_jcs(integ.key_registry_snapshot_locator.to_dict()) != canonicalize_jcs(r_loc.to_dict()) or integ.key_id != akid:
        raise ClosedValidationError(f"{sid}: integrity, registry locator, or signer mismatch")
    ts_us = parse_timestamp_utc_micros(obj["issued_at_utc"], field_name=f"{sid}.issued_at_utc", allow_whole_seconds=True)
    if ts_us >= parse_timestamp_utc_micros(obj["valid_until_utc"], field_name=f"{sid}.valid_until_utc", allow_whole_seconds=True) or type(obj["maximum_age_seconds"]) is not int or obj["maximum_age_seconds"] < 1: raise ClosedValidationError(f"{sid}: invalid validity window")
    _check_registry_issued_before_envelope(reg, ts_us); entry = _select_registry_entry(reg, key_id=akid)
    if entry.get("role") != "trust_anchor" or not any(isinstance(i, Mapping) and i.get("schema") == sid and i.get("action") == act for i in (entry.get("allowed_actions") if isinstance(entry.get("allowed_actions"), list) else ())): raise ClosedValidationError(f"{sid}: signer lacks trust_anchor grant ({sid!r}, {act!r})")
    if _validate_registry_entry(entry, key_id=akid, schema_id=sid, env_ts_us=ts_us) != araw: raise ClosedValidationError(f"{sid}: signer key != pinned trust anchor")
    _verify_openssl_ed25519(araw, p1_signing_message(obj, dom), decode_strict_base64(integ.signature_base64, field_name="sig", expected_len=64), timeout=timeout)
def _load_ret_key_state_node(raw_store: CellObjectStorePort, h_loc: ArtifactLocator, anchor: tuple[str, str, bytes, Mapping[str, Any]], timeout: int) -> tuple[dict[str, Any], dict[str, Any], str, dict[str, Any]]:
    head = _raw_ret_doc(raw_store, h_loc); s_loc = ArtifactLocator.from_dict(head.get("current_state_locator"), expected_type=_KEY_STATE_SCHEMA)
    if type(head.get("epoch")) is not int or head["epoch"] < 1 or s_loc.content_digest != head.get("current_state_digest"): raise ClosedValidationError("current_key_state_head: invalid epoch or state digest")
    state = _raw_ret_doc(raw_store, s_loc); r_loc = ArtifactLocator.from_dict(state.get("registry_locator"), expected_type=_KEY_REGISTRY_SCHEMA)
    if type(state.get("epoch")) is not int or state.get("epoch") != head["epoch"] or state.get("cell_id") != head.get("cell_id") or state.get("issued_at_utc") != head.get("issued_at_utc"): raise ClosedValidationError("current_key_state: mismatch with head")
    r_dig, h_reg = _load_anchor_hist_reg(raw_store, r_loc, anchor, timeout)
    exp_ks = [{"key_id": e["key_id"], "public_key_sha256": e["public_key_sha256"], "lifecycle_state": e["lifecycle_state"]} for e in h_reg.get("entries", []) if isinstance(e, Mapping)]
    if canonicalize_jcs(state.get("key_states")) != canonicalize_jcs(exp_ks): raise ClosedValidationError("current_key_state: key_states != registry entries")
    _verify_ret_key_node(head, _KEY_HEAD_KEYS, _KEY_STATE_HEAD_SCHEMA, _KEY_HEAD_DOMAIN, "current_key_state_head_issue", h_reg, r_loc, anchor, timeout)
    _verify_ret_key_node(state, _KEY_STATE_KEYS, _KEY_STATE_SCHEMA, _KEY_STATE_DOMAIN, "current_key_state_issue", h_reg, r_loc, anchor, timeout)
    return head, state, r_dig, h_reg
_RET_TS_EXCLUDED = frozenset({"valid_until_utc", "shadow_authorization_expires_at_utc", "coverage_start_at_utc", "coverage_end_at_utc", "bucket_start_at_utc", "bucket_end_at_utc", "started_at_utc", "ended_at_utc", "effective_cutover_at_utc"})
_RET_SCHEMA_TS_FIELDS = {f"smart_ads/{k}": v for k, v in {"cutover_execution_result/v1": ("effective_cutover_at_utc",), "stabilization_hour_bucket/v1": ("evaluated_at_utc",), "stabilization_period_completion_record/v1": ("completed_at_utc",), "incident_rollback_result/v1": ("effective_legacy_path_transition_at_utc", "completed_at_utc"), "incident_rollback_receipt/v1": ("completed_at_utc",), "clock_attestation/v1": ("now_utc", "issued_at_utc")}.items()}
_RET_NESTED_TS = (("candidate_execution", "retrieved_at_utc"), ("reference_execution", "retrieved_at_utc"), ("retrieval_context", "retrieved_at_utc"), ("flag_readback_probe", "probed_at_utc"), ("fallback_health_probe", "probed_at_utc"))
_S16_INC_EFFECT_ROLES = {**{(f"smart_ads/{s}/v1", a): (r, a) for a in ("incident_rollback", "cutover_execution") for s, r in (("authorization_reservation_record", "reservation_service"), ("authorization_consumption_record", "consumption_ledger"), ("effect_proof", "readiness_builder"))}, ("smart_ads/authorization_receipt/v1", "incident_rollback"): ("incident_rollback_authorizer", "incident_rollback"), ("smart_ads/authorization_receipt/v1", "cutover_execution"): ("cutover_authorizer", "cutover_execution"), ("smart_ads/execution_receipt/v1", "incident_rollback"): ("rollback_executor", "incident_rollback"), ("smart_ads/execution_receipt/v1", "cutover_execution"): ("cutover_executor", "cutover_execution")}
_S16_INC_MODE_ROLES = {f"smart_ads/{k}": v for k, v in {"rollback_prestate_record/v1": "rollback_verifier", "rollback_toggle_event/v1": "toggle_executor", "feature_flag_ack_record/v1": "hermes_runtime", "rollback_drain_record/v1": "routing_runtime", "feature_flag_readback_record/v1": "hermes_runtime", "rollback_query_log/v1": "rollback_verifier"}.items()}
_S16_SIGN_ROLES = {f"smart_ads/{k}": v for k, v in {"stabilization_hour_bucket/v1": "monitoring_verifier", "stabilization_period_completion_record/v1": "stabilization_verifier", "incident_rollback_result/v1": "rollback_executor", "incident_rollback_receipt/v1": "rollback_verifier", "capability_invalidation_transition/v1": "capability_registry_authority", "incident_event_stream_checkpoint/v1": "consumption_ledger"}.items()}
_S16_PINNED_SIGN_ROLES = {f"smart_ads/{k}": v for k, v in {
    "cutover_execution_result/v1": "cutover_executor", "gate4_verification_record/v1": "gate4_verifier", "gate4_freshness_profile/v1": "gate4_policy_owner", "consumer_deployment_readback/v1": "hermes_deployment_surface_verifier", "clock_attestation/v1": "clock", "consumer_feature_flag_contract/v1": "consumer_routing_verifier",
    "migration_manifest/v1": "readiness_builder", "manifest_validation_record/v1": "readiness_validator", "readiness_attestation_payload/v1": "readiness_validator", "readiness_attestation/v1": "readiness_attestor", "deployment_config_execution_result/v1": "deployment_verifier", "workload_identity_execution_result/v1": "workload_identity_verifier",
    "legacy_seam_release/v1": "protected_release_verifier", "ibvi_ads_delegation_contract/v1": "consumer_routing_verifier", "live_certification_head/v1": "certification_head_service", "live_certification_transition/v1": "certification_transition_authority", "live_certification_certificate/v1": "certification_transition_authority",
}.items()}
def _ret_envelope_ts_us(envelope: Mapping[str, Any]) -> list[int]:
    if (s_fields := _RET_SCHEMA_TS_FIELDS.get(str(envelope.get("$schema")))) is not None:
        vals = [envelope[k] for k in s_fields if envelope.get(k) is not None]
    else:
        top = {k: envelope[k] for k in ("now_utc", "issued_at_utc", "created_at", "generated_at", "certificate_issued_at_utc") if envelope.get(k) is not None}
        top.update({k: v for k, v in envelope.items() if type(k) is str and k.endswith("_at_utc") and k not in _RET_TS_EXCLUDED and v is not None})
        vals = [*top.values(), *(envelope[p][c] for p, c in _RET_NESTED_TS if isinstance(envelope.get(p), Mapping) and envelope[p].get(c) is not None)]
    return sorted({parse_timestamp_utc_micros(v, field_name="envelope.ts", allow_whole_seconds=True) for v in vals})
def _check_s16_ret_role_grant(envelope: Mapping[str, Any], reg_doc: Mapping[str, Any], key_id: str, *, pinned: bool = False) -> None:
    sch, act, mode = envelope.get("$schema"), envelope.get("action"), envelope.get("rollback_mode")
    sign_role = _S16_SIGN_ROLES.get(sch) or (_S16_PINNED_SIGN_ROLES.get(sch) if (pinned or isinstance(reg_doc.get("integrity"), Mapping)) else None)
    req = _S16_INC_EFFECT_ROLES.get((sch, act)) or ((_S16_INC_MODE_ROLES[sch], "incident_rollback") if sch in _S16_INC_MODE_ROLES and mode == "incident_rollback" else ((sign_role, "sign") if sign_role is not None else None))
    if req is None: return
    exp_role, exp_act = req; entry = _select_registry_entry(reg_doc, key_id=key_id)
    if entry.get("role") != exp_role: raise ClosedValidationError(f"verifier: {sch} signer role {entry.get('role')!r} != {exp_role!r}")
    if not isinstance(al := entry.get("allowed_actions"), list) or not any(isinstance(i, Mapping) and i.get("schema") == sch and i.get("action") == exp_act for i in al):
        raise ClosedValidationError(f"verifier: {sch} signer lacks grant ({sch!r}, {exp_act!r})")
def _check_ret_dep_epoch(envelope: Mapping[str, Any], integ: P1Integrity, reg_doc: Mapping[str, Any], next_iss_us: int | None, pinned_reg: Mapping[str, Any]) -> None:
    sch, entry, ts_list = envelope["$schema"], _select_registry_entry(reg_doc, key_id=integ.key_id), _ret_envelope_ts_us(envelope)
    if ts_list:
        for ts_us in ts_list:
            _check_registry_issued_before_envelope(reg_doc, ts_us); _validate_registry_entry(entry, key_id=integ.key_id, schema_id=sch, env_ts_us=ts_us)
            if next_iss_us is not None and ts_us >= next_iss_us: raise ClosedValidationError("verifier: envelope timestamp postdates successor registry epoch issuance")
    elif next_iss_us is not None:
        raw32 = _validate_registry_entry(entry, key_id=integ.key_id, schema_id=sch, env_ts_us=None)
        if _validate_registry_entry(_select_registry_entry(pinned_reg, key_id=integ.key_id), key_id=integ.key_id, schema_id=sch, env_ts_us=None) != raw32:
            raise ClosedValidationError("verifier: pinned registry pubkey mismatch for timeless envelope")
        _check_s16_ret_role_grant(envelope, pinned_reg, integ.key_id, pinned=True)
def _load_ret_lineage(raw_store: CellObjectStorePort, head_digest: str, pinned_digest: str, anchor: tuple[str, str, bytes, Mapping[str, Any]], timeout: int, pre_heads: tuple[str, ...] = ()) -> tuple[dict[str, Mapping[str, Any]], dict[str, int | None]]:
    cur, seen, newer, head_regs = ArtifactLocator.from_digest(_KEY_STATE_HEAD_SCHEMA, head_digest), set(), None, []
    for _ in range(256):
        if cur.content_digest in seen: raise ClosedValidationError("current_key_state_head: cycle in predecessor chain")
        seen.add(cur.content_digest); head, state, r_dig, h_reg = _load_ret_key_state_node(raw_store, cur, anchor, timeout)
        if newer is None and r_dig != pinned_digest: raise ClosedValidationError("current_key_state_head: tip registry != pinned key_registry_snapshot_digest")
        if newer is not None:
            nh, ns, nr = newer
            if head["cell_id"] != nh["cell_id"] or head["epoch"] + 1 != nh["epoch"] or parse_timestamp_utc_micros(head["issued_at_utc"], field_name="h.iss", allow_whole_seconds=True) > parse_timestamp_utc_micros(nh["issued_at_utc"], field_name="nh.iss", allow_whole_seconds=True) or canonicalize_jcs(ns["predecessor_state_locator"]) != canonicalize_jcs(head["current_state_locator"]) or h_reg["epoch"] > nr["epoch"] or (h_reg["epoch"] == nr["epoch"] and canonicalize_jcs(h_reg) != canonicalize_jcs(nr)): raise ClosedValidationError("current_key_state_head: broken lineage continuity")
        head_regs.append((r_dig, h_reg))
        if head["epoch"] == 1:
            if head["predecessor_head_locator"] is not None or head["predecessor_head_digest"] is not None or state["predecessor_state_locator"] is not None: raise ClosedValidationError("current_key_state_head: non-null genesis predecessor")
            head_regs.reverse()
            if len(pre_heads) != head_regs[0][1]["epoch"] - 1: raise ClosedValidationError("current_key_state_head: pre-head registry count mismatch")
            by_ep = {ep: _load_anchor_hist_reg(raw_store, ArtifactLocator.from_digest(_KEY_REGISTRY_SCHEMA, d), anchor, timeout) for ep, d in enumerate(pre_heads, start=1)}
            if any(reg["epoch"] != ep for ep, (_, reg) in by_ep.items()): raise ClosedValidationError("key_authorization_registry: pre-head epoch mismatch")
            for r_d, reg_d in head_regs:
                if (ep := reg_d["epoch"]) in by_ep and by_ep[ep][0] != r_d: raise ClosedValidationError("key_authorization_registry: same-epoch fork")
                by_ep[ep] = (r_d, reg_d)
            tip_ep = head_regs[-1][1]["epoch"]
            if len(by_ep) != tip_ep or set(by_ep) != set(range(1, tip_ep + 1)): raise ClosedValidationError("key_authorization_registry: non-contiguous epoch sequence")
            ordered = [by_ep[ep] for ep in range(1, tip_ep + 1)]
            for (_, ro), (_, rn) in zip(ordered, ordered[1:]): _verify_ret_lineage_pair(ro, rn)
            next_iss = {ordered[i][0]: (parse_timestamp_utc_micros(ordered[i + 1][1]["issued_at_utc"], field_name="next.iss", allow_whole_seconds=True) if i + 1 < len(ordered) else None) for i in range(len(ordered))}
            return {d: r for d, r in ordered}, next_iss
        cur = ArtifactLocator.from_dict(head.get("predecessor_head_locator"), expected_type=_KEY_STATE_HEAD_SCHEMA)
        if cur.content_digest != head.get("predecessor_head_digest"): raise ClosedValidationError("current_key_state_head: predecessor_head_digest mismatch")
        newer = (head, state, h_reg)
    raise ClosedValidationError("current_key_state_head: predecessor chain exceeds max depth")
class _RetentionP1Verifier(P1SignatureVerifierPort):
    """Wrap core P1 verifier to support `incident_event_stream_checkpoint/v1` and trust-anchor lineage in retention CLI."""
    def __init__(self, inner: P1SignatureVerifierPort, trusted_reg_digest: str | None = None, head_digest: str | None = None, pre_heads: tuple[str, ...] = ()) -> None:
        self._inner = inner; self._trusted_reg_digest = None if trusted_reg_digest is None else validate_sha256_prefixed(trusted_reg_digest, field_name="key_registry_snapshot_digest")
        self._head_digest = None if head_digest is None else validate_sha256_prefixed(head_digest, field_name="current_key_state_head_digest")
        self._pre_heads, self._lineage = tuple(validate_sha256_prefixed(d, field_name="pre_head_registry_digest") for d in pre_heads), None
    def _ensure_lineage(self, store: CellObjectStorePort) -> tuple[dict[str, Mapping[str, Any]], dict[str, int | None]]:
        if self._lineage is None:
            raw_store, timeout, pin = (store._inner if isinstance(store, ReadOnlyGuardStore) else store), getattr(self._inner, "_timeout", 10), str(self._trusted_reg_digest)
            pinned = _raw_ret_doc(raw_store, ArtifactLocator.from_digest(_KEY_REGISTRY_SCHEMA, pin)); anchor = _verify_anchor_reg_doc(pinned, timeout)
            self._lineage = ({pin: pinned}, {pin: None}) if self._head_digest is None else _load_ret_lineage(raw_store, self._head_digest, pin, anchor, timeout, self._pre_heads)
        return self._lineage
    def verify_registry_read(self, *, locator: ArtifactLocator, store: CellObjectStorePort) -> None:
        if self._trusted_reg_digest is not None and locator.content_digest not in self._ensure_lineage(store)[0]:
            raise ClosedValidationError("verifier: key_authorization_registry digest not in authenticated trust-anchor lineage")
    def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
        timeout = getattr(self._inner, "_timeout", 10)
        if not isinstance(envelope, Mapping) or envelope.get("$schema") != _INC_CP_SCHEMA:
            self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
            integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
            if self._trusted_reg_digest is None:
                reg_doc = _load_verified_registry(store, integ.key_registry_snapshot_locator)
                _check_s16_ret_role_grant(envelope, reg_doc, integ.key_id); _check_ret_dep_epoch(envelope, integ, reg_doc, None, reg_doc)
            else:
                lineage, next_iss = self._ensure_lineage(store)
                if (r_d := integ.key_registry_snapshot_locator.content_digest) not in lineage: raise ClosedValidationError("verifier: dependency key_registry_snapshot_locator not in authenticated trust-anchor lineage")
                _check_s16_ret_role_grant(envelope, lineage[r_d], integ.key_id, pinned=True); _check_ret_dep_epoch(envelope, integ, lineage[r_d], next_iss[r_d], lineage[self._trusted_reg_digest])
            return
        if self._trusted_reg_digest is None: raise ClosedValidationError("verifier: --key-registry-snapshot-digest is required for checkpoint verification")
        if not isinstance(store, CellObjectStorePort) or domain_prefix != _INC_CP_PREFIX: raise ClosedValidationError("verifier: schema_id / domain_prefix mismatch")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        if integ.content_digest != p1_content_digest(envelope): raise ClosedValidationError("verifier: content_digest mismatch")
        if (exp_kid := getattr(self._inner, "_expected_key_id", None)) is not None and integ.key_id != exp_kid: raise ClosedValidationError("verifier: key_id mismatch against pubkey")
        if integ.key_registry_snapshot_locator.content_digest != self._trusted_reg_digest: raise ClosedValidationError("verifier: key_registry_snapshot_locator digest mismatch against pinned trust anchor")
        reg_doc = self._ensure_lineage(store)[0][self._trusted_reg_digest]; env_ts_us = parse_timestamp_utc_micros(envelope.get("stream_head_at_utc"), field_name="envelope.stream_head_at_utc", allow_whole_seconds=True)
        _check_registry_issued_before_envelope(reg_doc, env_ts_us); _check_s16_ret_role_grant(envelope, reg_doc, integ.key_id, pinned=True)
        raw32 = _validate_registry_entry(_select_registry_entry(reg_doc, key_id=integ.key_id), key_id=integ.key_id, schema_id=_INC_CP_SCHEMA, env_ts_us=env_ts_us)
        if (exp_raw := getattr(self._inner, "_expected_raw32", None)) is not None and raw32 != exp_raw: raise ClosedValidationError("verifier: pubkey bytes mismatch")
        _verify_openssl_ed25519(raw32, p1_signing_message(envelope, domain_prefix), decode_strict_base64(integ.signature_base64, field_name="integrity.signature_base64", expected_len=64), timeout=timeout)
class _RetentionReadOnlyGuardStore(ReadOnlyGuardStore):
    """ReadOnlyGuardStore extended for `incident_event_stream_checkpoint/v1` and trust-anchor registry checks."""
    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        doc = super().get_json_artifact(locator)
        if locator.artifact_type == _KEY_REGISTRY_SCHEMA and isinstance(self._verifier, _RetentionP1Verifier): self._verifier.verify_registry_read(locator=locator, store=self)
        if locator.artifact_type == RetentionRoot.SCHEMA and isinstance(self._verifier, _RetentionP1Verifier) and self._verifier._trusted_reg_digest is None:
            if isinstance((tgt := doc.get("target_artifact_locator")), Mapping) and tgt.get("artifact_type") == _KEY_REGISTRY_SCHEMA:
                raise ClosedValidationError("verifier: --key-registry-snapshot-digest is required to verify RetentionRoot targeting key_authorization_registry/v1")
        return doc
    def _verify_if_needed(self, locator: ArtifactLocator, doc: Mapping[str, Any]) -> None:
        if locator.artifact_type != _INC_CP_SCHEMA:
            super()._verify_if_needed(locator, doc); return
        integ = doc.get("integrity")
        if not (self._require_signed or (isinstance(integ, Mapping) and ("signature_base64" in integ or "content_digest" in integ))): return
        if (cache_key := (locator.artifact_type, locator.content_digest)) in self._verified_cache: return
        if self._verifier is not None: self._verifier.verify_p1_envelope_signature(envelope=doc, domain_prefix=_INC_CP_PREFIX, store=self)
        self._verified_cache.add(cache_key)
def _build_retention_verifier(params: Mapping[str, Any], req_signed: bool, raw_ver: P1SignatureVerifierPort | None) -> _RetentionP1Verifier | None:
    reg_d, head_d, pre_d = params.get("_cli_trusted_registry_digest"), params.get("_cli_current_key_state_head_digest"), params.get("_cli_pre_head_registry_digests")
    if (reg_d is not None or head_d is not None or pre_d is not None) and (not req_signed or raw_ver is None): raise ClosedValidationError("verifier: trust-anchor / lineage flags require --require-signed and active verifier")
    if (head_d is not None or pre_d is not None) and reg_d is None: raise ClosedValidationError("verifier: lineage flags require --key-registry-snapshot-digest")
    if pre_d is not None and head_d is None: raise ClosedValidationError("verifier: --pre-head-registry-digest requires --current-key-state-head-digest")
    if pre_d is not None and not isinstance(pre_d, list): raise ClosedValidationError("verifier: _cli_pre_head_registry_digests must be list")
    return None if raw_ver is None else _RetentionP1Verifier(raw_ver, reg_d, head_d, tuple(pre_d or ()))
def _op_verify_retention_closure(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params, req_signed = ctx["params"], ctx["require_signed"]
    verifier = _build_retention_verifier(params, req_signed, ctx["verifier"])
    ro_store, codec, mode = _RetentionReadOnlyGuardStore(ctx["store"], verifier=verifier, require_signed=req_signed), StdlibParquetLandingCodec(), params.get("mode")
    if mode == "closure":
        locs = _parse_locators(params.get("target_locators"), label="params.target_locators")
        if verifier is not None and verifier._trusted_reg_digest is None and any(x.artifact_type == _KEY_REGISTRY_SCHEMA for x in locs):
            raise ClosedValidationError("verifier: --key-registry-snapshot-digest is required to verify key_authorization_registry/v1 directly")
        cl = compute_retention_reachability_graph(locs, store=ro_store, parquet_codec=codec)
        return {"status": "PASS", "mode": "closure", "root_locators": [x.to_dict() for x in cl.root_locators], "reachable_object_refs": list(cl.reachable_object_refs), "reachable_artifact_locators": [x.to_dict() for x in cl.reachable_artifact_locators], "reachability_graph_digest": cl.reachability_graph_digest}
    if mode == "verify_root":
        root = _load_and_verify_retention_obj(params.get("root"), cls=RetentionRoot, ro_store=ro_store, verifier=verifier, require_signed=req_signed, label="params.root")
        if verifier is not None and verifier._trusted_reg_digest is None and root.target_artifact_locator.artifact_type == _KEY_REGISTRY_SCHEMA:
            raise ClosedValidationError("verifier: --key-registry-snapshot-digest is required to verify RetentionRoot targeting key_authorization_registry/v1")
        cl = verify_retention_root(root, store=ro_store, parquet_codec=codec, require_signed=req_signed)
        return {"status": "PASS", "mode": "verify_root", "root_locator": root.locator().to_dict(), "pinned_object_refs": list(cl.reachable_object_refs), "reachability_graph_digest": cl.reachability_graph_digest}
    if mode == "verify_head":
        head = _load_and_verify_retention_obj(params.get("head"), cls=RetentionRootSetHead, ro_store=ro_store, verifier=verifier, require_signed=req_signed, label="params.head")
        refs, g_dig = head_pinned_object_refs(head, store=ro_store, parquet_codec=codec)
        return {"status": "PASS", "mode": "verify_head", "head_locator": head.locator().to_dict(), "pinned_object_refs": sorted(refs), "reachability_graph_digest": g_dig}
    if mode == "verify_proofs": return _verify_retention_proofs_mode(params, ro_store=ro_store, codec=codec, verifier=verifier, require_signed=req_signed)
    raise ClosedValidationError(f"verify_retention_closure: unsupported mode {mode!r}")
PR4_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType({"publish_dataset_snapshot": _op_publish_dataset_snapshot, "verify_dataset_snapshot": _op_verify_dataset_snapshot, "execute_analysis_replay": _op_execute_analysis_replay, "execute_certified_report": _op_execute_certified_report, "verify_retention_closure": _op_verify_retention_closure})
'''
