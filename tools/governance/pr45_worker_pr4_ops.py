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


_INC_CP_SCHEMA = "smart_ads/incident_event_stream_checkpoint/v1"
_INC_CP_PREFIX = "SMART-ADS:INCIDENT-EVENT-STREAM-CHECKPOINT:V1\n"
_KEY_REG_DOMAIN = "SMART-ADS:KEY-REGISTRY:V1\n"


def _verify_anchor_reg_doc(reg_doc: Mapping[str, Any], timeout: int) -> None:
    reg_integ = reg_doc.get("integrity")
    req_keys = {"key_id", "key_registry_snapshot_locator", "content_digest", "signature_base64"}
    if not isinstance(reg_integ, Mapping) or set(reg_integ.keys()) != req_keys:
        raise ClosedValidationError("verifier: pinned registry integrity invalid")
    if reg_integ.get("key_registry_snapshot_locator") is not None:
        raise ClosedValidationError("verifier: pinned registry integrity locator must be null")
    key_id = validate_ed25519_key_id(reg_integ.get("key_id"), field_name="registry.integrity.key_id")
    if reg_integ.get("content_digest") != p1_content_digest(reg_doc):
        raise ClosedValidationError("verifier: pinned registry content_digest mismatch")
    anchor = _select_registry_entry(reg_doc, key_id=key_id)
    if anchor.get("role") != "trust_anchor":
        raise ClosedValidationError(f"verifier: registry signer role {anchor.get('role')!r} != 'trust_anchor'")
    allowed = anchor.get("allowed_actions")
    if not isinstance(allowed, list) or not any(
        isinstance(i, Mapping) and i.get("schema") == _KEY_REGISTRY_SCHEMA and i.get("action") == "registry_issue"
        for i in allowed
    ):
        raise ClosedValidationError("verifier: registry signer lacks registry_issue grant")
    reg_ts = parse_timestamp_utc_micros(
        reg_doc.get("issued_at_utc"), field_name="registry.issued_at_utc", allow_whole_seconds=True
    )
    raw32 = _validate_registry_entry(anchor, key_id=key_id, schema_id=_KEY_REGISTRY_SCHEMA, env_ts_us=reg_ts)
    sig64 = decode_strict_base64(
        reg_integ.get("signature_base64"), field_name="registry.integrity.signature_base64", expected_len=64
    )
    _verify_openssl_ed25519(raw32, p1_signing_message(reg_doc, _KEY_REG_DOMAIN), sig64, timeout=timeout)


def _verify_pinned_registry(
    store: CellObjectStorePort, reg_loc: ArtifactLocator | None, trusted_digest: str, timeout: int
) -> Mapping[str, Any]:
    if reg_loc is None or reg_loc.content_digest != trusted_digest:
        raise ClosedValidationError("verifier: key_registry_snapshot_locator digest mismatch against pinned trust anchor")
    reg_doc = _load_verified_registry(store, reg_loc)
    _verify_anchor_reg_doc(reg_doc, timeout)
    return reg_doc


class _RetentionP1Verifier(P1SignatureVerifierPort):
    """Wrap core P1 verifier to support `incident_event_stream_checkpoint/v1` and pinned trust anchor in retention CLI."""

    def __init__(self, inner: P1SignatureVerifierPort, trusted_reg_digest: str | None = None) -> None:
        self._inner = inner
        self._trusted_reg_digest = (
            None if trusted_reg_digest is None else validate_sha256_prefixed(
                trusted_reg_digest, field_name="key_registry_snapshot_digest"
            )
        )

    def _verify_trusted_anchor_for_non_cp(
        self, envelope: Any, store: CellObjectStorePort, timeout: int
    ) -> None:
        if self._trusted_reg_digest is None:
            return
        if isinstance(envelope, Mapping) and envelope.get("$schema") == _KEY_REGISTRY_SCHEMA:
            dig = ArtifactLocator.for_canonical_bytes(_KEY_REGISTRY_SCHEMA, canonicalize_jcs(envelope)).content_digest
            if dig != self._trusted_reg_digest:
                raise ClosedValidationError("verifier: key_authorization_registry digest mismatch against trust anchor")
            _verify_anchor_reg_doc(envelope, timeout)
            return
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        _verify_pinned_registry(store, integ.key_registry_snapshot_locator, self._trusted_reg_digest, timeout)

    def verify_p1_envelope_signature(
        self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort
    ) -> None:
        timeout = getattr(self._inner, "_timeout", 10)
        if not isinstance(envelope, Mapping) or envelope.get("$schema") != _INC_CP_SCHEMA:
            self._inner.verify_p1_envelope_signature(envelope=envelope, domain_prefix=domain_prefix, store=store)
            self._verify_trusted_anchor_for_non_cp(envelope, store, timeout)
            return
        if self._trusted_reg_digest is None:
            raise ClosedValidationError("verifier: --key-registry-snapshot-digest is required for checkpoint verification")
        if not isinstance(store, CellObjectStorePort) or domain_prefix != _INC_CP_PREFIX:
            raise ClosedValidationError("verifier: schema_id / domain_prefix mismatch")
        integ = P1Integrity.from_dict(envelope.get("integrity"), require_signed=True)
        if integ.content_digest != p1_content_digest(envelope):
            raise ClosedValidationError("verifier: content_digest mismatch")
        exp_key_id = getattr(self._inner, "_expected_key_id", None)
        if exp_key_id is not None and integ.key_id != exp_key_id:
            raise ClosedValidationError("verifier: key_id mismatch against pubkey")
        reg_doc = _verify_pinned_registry(
            store, integ.key_registry_snapshot_locator, self._trusted_reg_digest, timeout
        )
        env_ts_us = parse_timestamp_utc_micros(
            envelope.get("stream_head_at_utc"), field_name="envelope.stream_head_at_utc", allow_whole_seconds=True
        )
        _check_registry_issued_before_envelope(reg_doc, env_ts_us)
        entry = _select_registry_entry(reg_doc, key_id=integ.key_id)
        if entry.get("role") != "consumption_ledger":
            raise ClosedValidationError(
                f"verifier: checkpoint signer role {entry.get('role')!r} != 'consumption_ledger'"
            )
        allowed = entry.get("allowed_actions")
        if not isinstance(allowed, list) or not any(
            isinstance(i, Mapping) and i.get("schema") == _INC_CP_SCHEMA and i.get("action") == "sign"
            for i in allowed
        ):
            raise ClosedValidationError(f"verifier: checkpoint signer lacks grant ({_INC_CP_SCHEMA!r}, 'sign')")
        raw32 = _validate_registry_entry(entry, key_id=integ.key_id, schema_id=_INC_CP_SCHEMA, env_ts_us=env_ts_us)
        exp_raw32 = getattr(self._inner, "_expected_raw32", None)
        if exp_raw32 is not None and raw32 != exp_raw32:
            raise ClosedValidationError("verifier: pubkey bytes mismatch")
        sig64 = decode_strict_base64(integ.signature_base64, field_name="integrity.signature_base64", expected_len=64)
        _verify_openssl_ed25519(raw32, p1_signing_message(envelope, domain_prefix), sig64, timeout=timeout)


class _RetentionReadOnlyGuardStore(ReadOnlyGuardStore):
    """ReadOnlyGuardStore extended for signed `incident_event_stream_checkpoint/v1` verification."""

    def _verify_if_needed(self, locator: ArtifactLocator, doc: Mapping[str, Any]) -> None:
        if locator.artifact_type != _INC_CP_SCHEMA:
            super()._verify_if_needed(locator, doc)
            return
        integ = doc.get("integrity")
        is_signed = isinstance(integ, Mapping) and ("signature_base64" in integ or "content_digest" in integ)
        if not (self._require_signed or is_signed):
            return
        cache_key = (locator.artifact_type, locator.content_digest)
        if cache_key in self._verified_cache:
            return
        if self._verifier is not None:
            self._verifier.verify_p1_envelope_signature(envelope=doc, domain_prefix=_INC_CP_PREFIX, store=self)
        self._verified_cache.add(cache_key)


def _op_verify_retention_closure(ctx: Mapping[str, Any]) -> dict[str, Any]:
    params = ctx["params"]
    req_signed = ctx["require_signed"]
    raw_ver, trusted_reg = ctx["verifier"], params.get("_cli_trusted_registry_digest")
    if trusted_reg is not None and (not req_signed or raw_ver is None):
        raise ClosedValidationError("verifier: _cli_trusted_registry_digest requires --require-signed and active verifier")
    verifier = None if raw_ver is None else _RetentionP1Verifier(raw_ver, trusted_reg)
    ro_store = _RetentionReadOnlyGuardStore(ctx["store"], verifier=verifier, require_signed=req_signed)
    codec = StdlibParquetLandingCodec()
    mode = params.get("mode")
    if mode == "closure":
        locs = _parse_locators(params.get("target_locators"), label="params.target_locators")
        cl = compute_retention_reachability_graph(locs, store=ro_store, parquet_codec=codec)
        return {
            "status": "PASS",
            "mode": "closure",
            "root_locators": [x.to_dict() for x in cl.root_locators],
            "reachable_object_refs": list(cl.reachable_object_refs),
            "reachable_artifact_locators": [x.to_dict() for x in cl.reachable_artifact_locators],
            "reachability_graph_digest": cl.reachability_graph_digest,
        }
    if mode == "verify_root":
        root = _load_and_verify_retention_obj(
            params.get("root"), cls=RetentionRoot, ro_store=ro_store,
            verifier=verifier, require_signed=req_signed, label="params.root",
        )
        cl = verify_retention_root(root, store=ro_store, parquet_codec=codec, require_signed=req_signed)
        return {
            "status": "PASS", "mode": "verify_root", "root_locator": root.locator().to_dict(),
            "pinned_object_refs": list(cl.reachable_object_refs), "reachability_graph_digest": cl.reachability_graph_digest,
        }
    if mode == "verify_head":
        head = _load_and_verify_retention_obj(
            params.get("head"), cls=RetentionRootSetHead, ro_store=ro_store,
            verifier=verifier, require_signed=req_signed, label="params.head",
        )
        refs, g_dig = head_pinned_object_refs(head, store=ro_store, parquet_codec=codec)
        return {
            "status": "PASS", "mode": "verify_head", "head_locator": head.locator().to_dict(),
            "pinned_object_refs": sorted(refs), "reachability_graph_digest": g_dig,
        }
    if mode == "verify_proofs":
        return _verify_retention_proofs_mode(
            params, ro_store=ro_store, codec=codec, verifier=verifier, require_signed=req_signed
        )
    raise ClosedValidationError(f"verify_retention_closure: unsupported mode {mode!r}")


PR4_ACTION_HANDLERS: Mapping[str, Callable[[dict[str, Any]], dict[str, Any]]] = MappingProxyType(
    {
        "publish_dataset_snapshot": _op_publish_dataset_snapshot,
        "verify_dataset_snapshot": _op_verify_dataset_snapshot,
        "execute_analysis_replay": _op_execute_analysis_replay,
        "execute_certified_report": _op_execute_certified_report,
        "verify_retention_closure": _op_verify_retention_closure,
    }
)
'''
