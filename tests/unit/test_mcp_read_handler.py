"""Unit tests for `load_verified_snapshot_rows`, `McpVerifiedReadIndex`, and `VerifiedStoreMcpReadHandler`."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest

from smart_ads.analytics import (
    METRIC_WINDOW_COLUMNS,
    REPORT_EXECUTION_SCHEMA,
    AnalyticalCertificationRecord,
    AnalysisExecution,
    AnalysisPolicy,
    AnalysisReplayInputBundle,
    AnalysisResultSchema,
    AttestedCertificationInput,
    CanonicalResultEntry,
    CanonicalResultSet,
    CertificationInput,
    DerivedCertificationStatus,
    DuckDbBinaryObjectLocator,
    DuckDbExtensionBinaryLocator,
    DuckDbExtensionSpec,
    DuckDbQueryDefinition,
    DuckDbSessionSetting,
    EvaluationContext,
    EvaluationScope,
    ReportExecution,
    ResultColumn,
    TaggedScalarCell,
    derive_snapshot_restatement_history,
)
import smart_ads.application as application_pkg
from smart_ads.application import (
    GlobalDatasetCatalogService,
    McpVerifiedReadIndex,
    VerifiedStoreMcpReadHandler,
    execute_analysis_replay_bundle,
    execute_certified_report,
    load_verified_snapshot_rows,
    publish_dataset_snapshot,
)
import smart_ads.application.mcp_read_handler as mcp_read_handler_mod
from smart_ads.contracts import (
    ArtifactLocator,
    ClosedValidationError,
    CollectionResult,
    DateRange,
    FactKey,
    NormalizedCollectionFact,
    RetrievalContext,
    canonicalize_jcs,
    compute_normalized_fact_set_digest,
    loads_strict_json,
    project_collection_fact_to_landing_row,
)
from smart_ads.contracts.operational_evidence import AlgorithmProvenanceIdentity
from smart_ads.domain import (
    DatasetSnapshot,
    ExpectedResourceInventory,
    ExpectedResourceKey,
    GenerationManifest,
    PrivateRegistrySnapshot,
)
from smart_ads.ports import CellObjectStorePort, P1SignatureVerifierPort
from smart_ads.transports.mcp import McpReadHandlerPort, McpRuntimeContext, handle_mcp_request_bytes
from tests._signed_read import (
    PINNA_SCOPE,
    DeterministicDomainP1Verifier,
    SignedReadWorld,
    _put_git_prov,
    _put_signed_env as _put_signed_env,  # Re-export for the existing PR5 regression fixtures.
    _put_signed_obj,
    mcp_context as _mcp_ctx,
)
from tests.unit.test_curation_and_catalog import _CAMP_A, _clean_transport
from tests.unit.test_duckdb_replay_and_reporting import (
    DeterministicInMemoryDuckDbEngine,
    _METRIC_ORDER,
    _METRIC_UKEY,
)

_CAMP_B = "resource:" + ("b" * 51) + "a"
_CAMP_OUT = "resource:" + ("c" * 51) + "a"


def _make_two_campaign_facts(metric_date: str, *, clicks_a: str, clicks_b: str = "25") -> tuple[NormalizedCollectionFact, ...]:
    facts: list[NormalizedCollectionFact] = []
    for camp, clicks in ((_CAMP_A, clicks_a), (_CAMP_B, clicks_b)):
        fk_c = FactKey("binding:meta-primary", "account:ibvi-01", camp, "campaign", metric_date, "metric:clicks_v1", "source-metric:provider:pipeboard.clicks:v1", "attribution:not_applicable", "breakdown:none")
        fk_i = FactKey("binding:meta-primary", "account:ibvi-01", camp, "campaign", metric_date, "metric:impressions_v1", "source-metric:provider:pipeboard.impressions:v1", "attribution:not_applicable", "breakdown:none")
        fk_s = FactKey("binding:meta-primary", "account:ibvi-01", camp, "campaign", metric_date, "metric:spend_v1", "source-metric:provider:pipeboard.spend:v1", "attribution:not_applicable", "breakdown:none")
        facts.extend((
            NormalizedCollectionFact(fk_c, "observed", "int64_count", clicks, "count", None),
            NormalizedCollectionFact(fk_i, "observed", "int64_count", "200", "count", None),
            NormalizedCollectionFact(fk_s, "observed", "int64_minor_currency", "5000", "minor_currency", "BRL"),
        ))
    return compute_normalized_fact_set_digest(facts)[0]


def _two_camp_window_rows(
    rows: tuple[ Any, ...], _q: DuckDbQueryDefinition
) -> tuple[tuple[TaggedScalarCell, ...], ...]:
    nov_rows = [r for r in rows if "2026-11-08" <= r.fact_key.metric_date <= "2026-11-10"]
    out: list[tuple[TaggedScalarCell, ...]] = []
    for camp in (_CAMP_A, _CAMP_B):
        for metric_ref in ("metric:clicks_v1", "metric:spend_v1"):
            m_rows = [r for r in nov_rows if r.fact_key.resource_ref == camp and r.fact_key.metric_semantic_ref == metric_ref]
            if not m_rows:
                continue
            total = sum(int(r.raw_numeric_value) for r in m_rows if r.raw_numeric_value is not None)
            sample = m_rows[0]
            ccy = TaggedScalarCell("null", None) if sample.currency is None else TaggedScalarCell("utf8", sample.currency)
            out.append((
                TaggedScalarCell("opaque_ref", camp), TaggedScalarCell("date", "2026-11-08"),
                TaggedScalarCell("date", "2026-11-10"), TaggedScalarCell("opaque_ref", metric_ref),
                TaggedScalarCell("utf8", "provider_observation"), TaggedScalarCell("utf8", "observed"),
                TaggedScalarCell("utf8", "not_applicable"), TaggedScalarCell("null", None),
                TaggedScalarCell("utf8", sample.value_type or "int64_count"), TaggedScalarCell("int64", str(total)),
                TaggedScalarCell("utf8", sample.unit or "count"), ccy,
            ))
    return tuple(out)


class McpHandlerWorld(SignedReadWorld):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(scope=PINNA_SCOPE, **kwargs)
        self._init_snapshots()
        self._init_analytics_and_reports()
        self.default_index = self.build_index()
        self.default_handler = VerifiedStoreMcpReadHandler(self.default_index)

    def _store_op_read(self, metric_date: str, tag: str, *, clicks_a: str, collected_at: str) -> ArtifactLocator:
        read = self._reserve_read(metric_date, tag, (_CAMP_A, _CAMP_B))
        adm, adm_loc = read.admission, read.admission_locator
        facts = _make_two_campaign_facts(metric_date, clicks_a=clicks_a)
        _, f_dig = compute_normalized_fact_set_digest(facts)
        rctx = RetrievalContext(collected_at, f"observation:{tag}", "pipeboard-0.1.0", "1.0.0")
        cands = tuple(sorted((project_collection_fact_to_landing_row(f, rctx) for f in facts), key=lambda r: r.candidate_sort_key_jcs()))
        result = CollectionResult(adm_loc, adm_loc.content_digest, "operational", self.reg_loc, self.reg_loc.content_digest, adm.requested_capabilities, adm.requested_capabilities, rctx, _clean_transport(), cands, facts, f_dig, ())
        return self._record_read(read, result, f_dig)

    def _commit_cut(
        self, svc: GlobalDatasetCatalogService, gm: GenerationManifest, gm_loc: ArtifactLocator,
    ) -> tuple[DatasetSnapshot, ArtifactLocator, ArtifactLocator]:
        _, snapshot = self._commit_signed_cut(svc, gm, gm_loc)
        signed, loc = publish_dataset_snapshot(
            snapshot_id=snapshot.snapshot_id, created_at=snapshot.created_at,
            cut_receipt_locator=snapshot.catalog_cut_receipt_locator, store=self.store, integrity=snapshot.integrity,
        )
        return signed, loc, signed.catalog_cut_receipt_locator

    def _init_snapshots(self) -> None:
        svc = GlobalDatasetCatalogService(self.store, self.epoch0_loc, parquet_codec=self.codec, require_signed=True)
        ev_oct = self._store_op_read("2026-10-31", "oct", clicks_a="12", collected_at="2026-11-01T03:02:00.000000Z")
        self.gm_oct, self.gm_oct_loc, _ = self._materialize_gen("oct", "genesis", "2026-10-31", ev_oct, self.epoch0_loc, None, None, (), None)
        _, snap0_loc, cut1_loc = self._commit_cut(svc, gm=self.gm_oct, gm_loc=self.gm_oct_loc)
        ev_n1 = self._store_op_read("2026-11-10", "nov1", clicks_a="999", collected_at="2026-11-11T03:02:00.000000Z")
        self.gm_nov1, self.gm_nov1_loc, self.cur_nov1_loc = self._materialize_gen("nov1", "incremental", "2026-11-10", ev_n1, svc.current_head()[0], snap0_loc, cut1_loc, (), None)
        self.snap1, self.snap1_loc, cut2_loc = self._commit_cut(svc, gm=self.gm_nov1, gm_loc=self.gm_nov1_loc)
        ev_n2 = self._store_op_read("2026-11-10", "nov2", clicks_a="0", collected_at="2026-11-11T03:04:00.000000Z")
        self.gm_nov2, self.gm_nov2_loc, self.cur_nov2_loc = self._materialize_gen("nov2", "incremental", "2026-11-10", ev_n2, svc.current_head()[0], self.snap1_loc, cut2_loc, (self.gm_nov1_loc,), self.gm_nov1_loc)
        self.snap2, self.snap2_loc, _ = self._commit_cut(svc, gm=self.gm_nov2, gm_loc=self.gm_nov2_loc)

    def _run_certified_chain(
        self, tag: str, snap_loc: ArtifactLocator, cur_loc: ArtifactLocator,
        hist_locs: tuple[ArtifactLocator, ...], lineage_gms: tuple[GenerationManifest, ...],
    ) -> tuple[ReportExecution, ArtifactLocator, ArtifactLocator, AnalyticalCertificationRecord, ArtifactLocator, tuple[ArtifactLocator, ...]]:
        l_rows = tuple(r for gm in lineage_gms for pq in gm.parquet_object_locators for r in self.codec.decode_and_verify_landing_rows(self.store.get_bytes(pq.object_ref, expected_size_bytes=pq.size_bytes), expected_partition_key=pq.partition_key))
        eval_ctx = EvaluationContext(self.policy, EvaluationScope("tenant:ibvi", "scope:campaigns-active", "campaign", "meta", "BRL"), "2026-11-11T03:15:00.000000Z", "2026-11-10", 1, "2026-11-10", self.eval_inv, "result:metrics", derive_snapshot_restatement_history(self.eval_inv, l_rows))
        cols = tuple(ResultColumn(n, t, nl) for n, t, nl in METRIC_WINDOW_COLUMNS)
        q_m = DuckDbQueryDefinition("result:metrics", "query:metrics", "SELECT 1", self.metrics_schema_loc, "relation", cols, _METRIC_UKEY, _METRIC_ORDER)
        exts = (DuckDbExtensionSpec("parquet", "1.5.5", "explicit_local_binary", DuckDbExtensionBinaryLocator.for_binary_bytes(self.ext_bytes)),)
        raw_b = AnalysisReplayInputBundle(f"bundle:{tag}", self.run_loc, snap_loc, "1.5.5", DuckDbBinaryObjectLocator.for_binary_bytes(self.duck_bytes), exts, (DuckDbSessionSetting("threads", TaggedScalarCell("int64", "1")),), (), (q_m,), self.policy_loc, (self.tmpl_loc,))
        _, b_loc = _put_signed_obj(self.store, raw_b, self.key_reg_loc, secret=self._secret)
        eng = DeterministicInMemoryDuckDbEngine({"result:metrics": _two_camp_window_rows})
        _, _, u_res = execute_analysis_replay_bundle(bundle_locator=b_loc, store=self.store, parquet_codec=self.codec, duckdb_engine=eng, require_signed_inputs=True)
        s_res, _ = _put_signed_obj(self.store, u_res[0][0], self.key_reg_loc, secret=self._secret)
        s_exec_pre, _ = _put_signed_obj(self.store, AnalysisExecution(b_loc, CanonicalResultSet.build(b_loc, (CanonicalResultEntry.from_result(s_res),))), self.key_reg_loc, secret=self._secret)
        _, exec_loc, _ = execute_analysis_replay_bundle(bundle_locator=b_loc, store=self.store, parquet_codec=self.codec, duckdb_engine=eng, result_integrities={"result:metrics": s_res.integrity}, execution_integrity=s_exec_pre.integrity, require_signed_inputs=True)  # type: ignore[dict-item]
        att = (AttestedCertificationInput(CertificationInput(DerivedCertificationStatus.VERIFIED, "phase1_7b_base"), True),)
        _, _, _, _, u_f = execute_certified_report(report_id=f"rep:{tag}", executed_at_utc="2026-11-11T03:20:00Z", bundle_locator=b_loc, execution_locator=exec_loc, evaluation_context=eval_ctx, expected_resource_inventory_locator=self.eval_inv_loc, curation_execution_locator=cur_loc, restatement_history_generation_locators=hist_locs, attested_certification_inputs=att, report_template_provenance_locator=self.tmpl_loc, render_algorithm_identity=self.render_alg, store=self.store, parquet_codec=self.codec)
        f_ints = tuple(_put_signed_obj(self.store, f, self.key_reg_loc, secret=self._secret)[0].integrity for f, _ in u_f)
        _, _, u_c2, _, _ = execute_certified_report(report_id=f"rep:{tag}", executed_at_utc="2026-11-11T03:20:00Z", bundle_locator=b_loc, execution_locator=exec_loc, evaluation_context=eval_ctx, expected_resource_inventory_locator=self.eval_inv_loc, curation_execution_locator=cur_loc, restatement_history_generation_locators=hist_locs, attested_certification_inputs=att, report_template_provenance_locator=self.tmpl_loc, render_algorithm_identity=self.render_alg, store=self.store, parquet_codec=self.codec, finding_integrities=f_ints)  # type: ignore[arg-type]
        c_int = _put_signed_obj(self.store, u_c2, self.key_reg_loc, secret=self._secret)[0].integrity
        u_r3, _, _, _, _ = execute_certified_report(report_id=f"rep:{tag}", executed_at_utc="2026-11-11T03:20:00Z", bundle_locator=b_loc, execution_locator=exec_loc, evaluation_context=eval_ctx, expected_resource_inventory_locator=self.eval_inv_loc, curation_execution_locator=cur_loc, restatement_history_generation_locators=hist_locs, attested_certification_inputs=att, report_template_provenance_locator=self.tmpl_loc, render_algorithm_identity=self.render_alg, store=self.store, parquet_codec=self.codec, finding_integrities=f_ints, certification_integrity=c_int)  # type: ignore[arg-type]
        r_int = _put_signed_obj(self.store, u_r3, self.key_reg_loc, secret=self._secret)[0].integrity
        rep, rep_loc, cert, cert_loc, f_pairs = execute_certified_report(report_id=f"rep:{tag}", executed_at_utc="2026-11-11T03:20:00Z", bundle_locator=b_loc, execution_locator=exec_loc, evaluation_context=eval_ctx, expected_resource_inventory_locator=self.eval_inv_loc, curation_execution_locator=cur_loc, restatement_history_generation_locators=hist_locs, attested_certification_inputs=att, report_template_provenance_locator=self.tmpl_loc, render_algorithm_identity=self.render_alg, store=self.store, parquet_codec=self.codec, finding_integrities=f_ints, certification_integrity=c_int, report_integrity=r_int, require_signed_inputs=True)  # type: ignore[arg-type]
        return rep, rep_loc, exec_loc, cert, cert_loc, tuple(loc for _, loc in f_pairs)

    def _init_analytics_and_reports(self) -> None:
        rp, rp_loc = _put_git_prov(self.store, self.key_reg_loc, "aiconnai/smart-ads", "a" * 40, "src/smart_ads/analytics/reporting.py", b"# render", secret=self._secret)
        _, self.tmpl_loc = _put_git_prov(self.store, self.key_reg_loc, "aiconnai/smart-ads", "a" * 40, "src/smart_ads/analytics/template.json", b'{"v":1}', secret=self._secret)
        self.render_alg = AlgorithmProvenanceIdentity("algorithm:render-v1", "1.0.0", rp_loc, rp.repository, rp.commit_sha, rp.path, rp.git_blob_oid, rp.file_content_sha256, "cpython-3.12", REPORT_EXECUTION_SCHEMA)
        self.duck_bytes, self.ext_bytes = b"\x7fELF-duckdb-1.5.5", b"ext-parquet-1.5.5"
        self.store.put_bytes(self.duck_bytes)
        self.store.put_bytes(self.ext_bytes)
        raw_pol = AnalysisPolicy.from_dict({
            "$schema": "smart_ads/analysis_policy/v1", "policy_id": "policy:waste-restatement-v1", "policy_version": "1", "tenant_ref": "tenant:ibvi",
            "applicability_scope": {"resource_scope_ref": "scope:campaigns-active", "resource_level": "campaign", "ad_platform_ref": "meta", "currency": "BRL"},
            "validity": {"valid_from_utc": "2026-01-01T00:00:00.000000Z", "valid_until_utc": "2027-01-01T00:00:00.000000Z"},
            "rules": [
                {"rule_id": "rule:restatement-1d", "rule_type": "restatement", "lookback_days": 1, "restatement_kinds": ["value_change"]},
                {"rule_id": "rule:waste-3d", "rule_type": "waste", "window_days": 3, "spend_metric_ref": "metric:spend_v1", "outcome_metric_ref": "metric:clicks_v1", "min_spend_minor": "1000", "max_outcome_count": "0"},
            ],
        })
        self.policy, self.policy_loc = _put_signed_obj(self.store, raw_pol, self.key_reg_loc, secret=self._secret)
        cols = tuple(ResultColumn(n, t, nl) for n, t, nl in METRIC_WINDOW_COLUMNS)
        _, self.metrics_schema_loc = _put_signed_obj(self.store, AnalysisResultSchema("relation", cols, _METRIC_UKEY), self.key_reg_loc, secret=self._secret)
        u_keys = tuple(
            ExpectedResourceKey("binding:meta-primary", "account:ibvi-01", c, "campaign", d)
            for d in ("2026-10-31", "2026-11-10") for c in (_CAMP_A, _CAMP_B)
        )
        self.eval_inv, self.eval_inv_loc = _put_signed_obj(
            self.store,
            ExpectedResourceInventory("inventory:wide-001", self.reg_loc, self.reg_loc.content_digest, "tenant:ibvi", "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active", DateRange("2026-10-31", "2026-11-10", True), u_keys),
            self.key_reg_loc,
            secret=self._secret,
        )
        self.rep1, self.rep1_loc, self.exec1_loc, self.cert1, self.cert1_loc, self.f1_locs = self._run_certified_chain("s1", self.snap1_loc, self.cur_nov1_loc, (), (self.gm_oct, self.gm_nov1))
        self.rep2, self.rep2_loc, self.exec2_loc, self.cert2, self.cert2_loc, self.f2_locs = self._run_certified_chain("s2", self.snap2_loc, self.cur_nov2_loc, (self.gm_nov1_loc,), (self.gm_oct, self.gm_nov1, self.gm_nov2))

    def build_index(self, **overrides: Any) -> McpVerifiedReadIndex:
        scope_key = ("tenant:ibvi", "binding:meta-primary", "scope:campaigns-active")
        kwargs: dict[str, Any] = {
            "active_dataset_snapshot_locator": self.snap2_loc,
            "registry_snapshot_locator": self.reg_loc,
            "scope_inventory_locators": {scope_key: (self.eval_inv_loc,)},
            "findings_entries": (
                (self.snap1_loc, *scope_key, self.exec1_loc, self.cert1_loc, self.f1_locs, self.rep1.canonical_report_input),
                (self.snap2_loc, *scope_key, self.exec2_loc, self.cert2_loc, self.f2_locs, self.rep2_loc),
            ),
            "summary_report_entries": (
                (self.snap2_loc, *scope_key, "daily", "2026-11-10", "2026-11-10", self.rep2_loc),
                (self.snap2_loc, *scope_key, "weekly", "2026-11-04", "2026-11-10", self.rep2_loc),
            ),
            "store": self.store,
            "parquet_codec": self.codec,
            "signature_verifier": self.verifier,
            "require_signed": True,
        }
        kwargs.update(overrides)
        return McpVerifiedReadIndex.build(**kwargs)


@pytest.fixture(scope="module")
def world() -> McpHandlerWorld:
    return McpHandlerWorld()


def _call_wire(
    handler: McpReadHandlerPort, method: str, params: Mapping[str, Any], *, req_id: str | int = "req-1",
    ctx: McpRuntimeContext | None = None,
) -> dict[str, Any]:
    raw = canonicalize_jcs({"jsonrpc": "2.0", "id": req_id, "method": method, "params": dict(params)})
    outcome = handle_mcp_request_bytes(raw, ctx or _mcp_ctx(method), handler=handler)
    assert outcome.rejection is None and outcome.admitted_request is not None
    return loads_strict_json(outcome.wire_bytes)


def test_exports_and_index_direct_construction_guard(world: McpHandlerWorld) -> None:
    expected = ["McpVerifiedReadIndex", "VerifiedStoreMcpReadHandler", "load_verified_snapshot_rows"]
    assert mcp_read_handler_mod.__all__ == expected
    assert application_pkg.__all__ == sorted(application_pkg.__all__, key=lambda s: s.encode("utf-8"))
    for sym in expected:
        assert sym in application_pkg.__all__ and getattr(application_pkg, sym) is getattr(mcp_read_handler_mod, sym)
    idx = world.build_index()
    handler = VerifiedStoreMcpReadHandler(idx)
    assert isinstance(handler, McpReadHandlerPort)
    with pytest.raises(ClosedValidationError):
        VerifiedStoreMcpReadHandler("not-an-index")  # type: ignore[arg-type]
    with pytest.raises(ClosedValidationError):
        McpVerifiedReadIndex(
            world.reg_loc, world.registry, world.snap2_loc, world.snap2, (), {}, {}, {},
            True, frozenset(), world.codec, {}, (), (), object(),
        )


def test_load_verified_snapshot_rows_active_heads_sorting_and_p1_gate(world: McpHandlerWorld) -> None:
    verifier = DeterministicDomainP1Verifier()
    snap, rows = load_verified_snapshot_rows(
        world.snap2_loc, store=world.store, parquet_codec=world.codec, signature_verifier=verifier, require_signed=True
    )
    assert snap == world.snap2
    assert DatasetSnapshot.SCHEMA in verifier.verified_schemas
    assert GenerationManifest.SCHEMA in verifier.verified_schemas
    assert len(rows) == 12
    jcs_keys = [canonicalize_jcs(r.fact_key.to_dict()) for r in rows]
    assert jcs_keys == sorted(jcs_keys) and len(set(jcs_keys)) == 12
    nov_clicks_a = [r for r in rows if r.fact_key == FactKey("binding:meta-primary", "account:ibvi-01", _CAMP_A, "campaign", "2026-11-10", "metric:clicks_v1", "source-metric:provider:pipeboard.clicks:v1", "attribution:not_applicable", "breakdown:none")]
    assert len(nov_clicks_a) == 1 and nov_clicks_a[0].raw_numeric_value == "0"
    with pytest.raises(ClosedValidationError):
        load_verified_snapshot_rows(world.snap2_loc, store=world.store, parquet_codec=world.codec, signature_verifier=None, require_signed=True)
    snap_u, rows_u = load_verified_snapshot_rows(world.snap2_loc, store=world.store, parquet_codec=world.codec, signature_verifier=None, require_signed=False)
    assert snap_u == world.snap2 and rows_u == rows


def test_load_verified_snapshot_rows_rejects_bad_signature_or_corrupt_parquet(world: McpHandlerWorld) -> None:
    class RejectingVerifier(P1SignatureVerifierPort):
        def verify_p1_envelope_signature(self, *, envelope: Mapping[str, Any], domain_prefix: str, store: CellObjectStorePort) -> None:
            raise ValueError("bad Ed25519 signature")

    with pytest.raises(ClosedValidationError):
        load_verified_snapshot_rows(world.snap2_loc, store=world.store, parquet_codec=world.codec, signature_verifier=RejectingVerifier(), require_signed=True)

    class CorruptParquetStore(CellObjectStorePort):
        def put_bytes(self, raw: bytes) -> str:
            return world.store.put_bytes(raw)

        def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
            raw = world.store.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)
            return b"X" * len(raw)

        def has_object(self, object_ref: str) -> bool:
            return world.store.has_object(object_ref)

        def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator:
            return world.store.put_json_artifact(schema_id, payload)

        def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
            return world.store.get_json_artifact(locator)

    with pytest.raises(ClosedValidationError):
        load_verified_snapshot_rows(world.snap2_loc, store=CorruptParquetStore(), parquet_codec=world.codec, signature_verifier=world.verifier, require_signed=True)


def test_index_build_rejects_mismatched_inventory_duplicates_and_bad_windows(world: McpHandlerWorld) -> None:
    scope_key = ("tenant:ibvi", "binding:meta-primary", "scope:campaigns-active")
    other_reg_loc = ArtifactLocator.from_digest(PrivateRegistrySnapshot.SCHEMA, "sha256:" + ("f" * 64))
    _, bad_inv_loc = _put_signed_obj(
        world.store,
        ExpectedResourceInventory("inventory:bad-reg", other_reg_loc, other_reg_loc.content_digest, "tenant:ibvi", "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active", DateRange("2026-11-10", "2026-11-10", True), (ExpectedResourceKey("binding:meta-primary", "account:ibvi-01", _CAMP_A, "campaign", "2026-11-10"),)),
        world.key_reg_loc,
    )
    with pytest.raises(ClosedValidationError):
        world.build_index(scope_inventory_locators={scope_key: (bad_inv_loc,)})
    with pytest.raises(ClosedValidationError):
        world.build_index(scope_inventory_locators={("tenant:ibvi", "binding:meta-primary", "scope:other"): (world.eval_inv_loc,)})
    dup_f = (world.snap2_loc, *scope_key, world.exec2_loc, world.cert2_loc, world.f2_locs, world.rep2_loc)
    with pytest.raises(ClosedValidationError):
        world.build_index(findings_entries=(dup_f, dup_f))
    with pytest.raises(ClosedValidationError):
        world.build_index(findings_entries=((world.snap1_loc, *scope_key, world.exec2_loc, world.cert2_loc, world.f2_locs, world.rep2_loc),))
    with pytest.raises(ClosedValidationError):
        world.build_index(summary_report_entries=((world.snap2_loc, *scope_key, "weekly", "2026-11-05", "2026-11-10", world.rep2_loc),))
    with pytest.raises(ClosedValidationError):
        world.build_index(summary_report_entries=((world.snap2_loc, *scope_key, "daily", "2026-11-09", "2026-11-09", world.rep2_loc),))


def test_handler_registry_freshness_and_scope_gates_fail_closed_32603(world: McpHandlerWorld) -> None:
    handler = world.default_handler
    method = "smart_ads.queries.get_campaign_performance_v1"
    base_params = {
        "tenant_ref": "tenant:ibvi",
        "binding_ref": "binding:meta-primary",
        "resource_scope_ref": "scope:campaigns-active",
        "date_range": {"start_date": "2026-11-10", "end_date": "2026-11-10"},
    }
    bad_contexts = (
        _mcp_ctx(method, front_ref="front:unauthorized"),
        _mcp_ctx(method, profile_ref="profile:unauthorized"),
        _mcp_ctx(method, tenant_ref="tenant:other", issued_at_utc="2026-11-12T12:00:00Z"),
        _mcp_ctx(method, clock_lower_utc="2026-11-09T23:59:59Z", clock_upper_utc="2026-11-10T00:00:01Z", issued_at_utc="2026-11-09T23:50:00Z"),
        _mcp_ctx(method, clock_lower_utc="2026-11-14T23:59:59Z", clock_upper_utc="2026-11-15T00:00:00Z", issued_at_utc="2026-11-14T23:50:00Z", valid_until_utc="2026-11-15T00:10:00Z"),
    )
    for idx, bad_ctx in enumerate(bad_contexts):
        p = {**base_params, "tenant_ref": bad_ctx.delegation_context.tenant_ref}  # type: ignore[union-attr]
        resp = _call_wire(handler, method, p, req_id=f"gate-{idx}", ctx=bad_ctx)
        assert resp == {"jsonrpc": "2.0", "id": f"gate-{idx}", "error": {"code": -32603, "message": "Internal error"}}
    with pytest.raises(ClosedValidationError):
        handler.handle("not-an-admitted-request")  # type: ignore[arg-type]


def test_registry_freshness_edges_lower_inclusive_upper_exclusive(world: McpHandlerWorld) -> None:
    method = "smart_ads.queries.get_campaign_performance_v1"
    params = {
        "tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary",
        "resource_scope_ref": "scope:campaigns-active",
        "date_range": {"start_date": "2026-11-10", "end_date": "2026-11-10"},
    }
    closed = {"jsonrpc": "2.0", "error": {"code": -32603, "message": "Internal error"}}
    cases = (
        ("lower==issued_at", dict(clock_lower_utc="2026-11-10T00:00:00Z", clock_upper_utc="2026-11-10T00:00:01Z",
                                  issued_at_utc="2026-11-09T23:50:00Z", valid_until_utc="2026-11-10T00:10:00Z"), True),
        ("upper==valid_until-1s", dict(clock_lower_utc="2026-11-14T23:59:58Z", clock_upper_utc="2026-11-14T23:59:59Z",
                                       issued_at_utc="2026-11-14T23:50:00Z", valid_until_utc="2026-11-15T00:10:00Z"), True),
        ("upper==valid_until", dict(clock_lower_utc="2026-11-14T23:59:59Z", clock_upper_utc="2026-11-15T00:00:00Z",
                                    issued_at_utc="2026-11-14T23:50:00Z", valid_until_utc="2026-11-15T00:10:00Z"), False),
        ("lower<issued_at", dict(clock_lower_utc="2026-11-09T23:59:59Z", clock_upper_utc="2026-11-10T00:00:00Z",
                                 issued_at_utc="2026-11-09T23:50:00Z", valid_until_utc="2026-11-10T00:10:00Z"), False),
    )
    for idx, (label, kw, admitted) in enumerate(cases):
        resp = _call_wire(world.default_handler, method, params, req_id=f"edge-{idx}", ctx=_mcp_ctx(method, **kw))
        if admitted:
            assert resp["result"]["$schema"] == "smart_ads/mcp_campaign_performance_result/v1", label
        else:
            assert resp == {**closed, "id": f"edge-{idx}"}, label


@pytest.mark.parametrize(
    "deferred_method",
    (
        "smart_ads.queries.get_ad_performance_v1",
        "smart_ads.queries.get_adset_performance_v1",
    ),
)
def test_deferred_ad_and_adset_methods_return_closed_32603(world: McpHandlerWorld, deferred_method: str) -> None:
    params = {
        "tenant_ref": "tenant:ibvi",
        "binding_ref": "binding:meta-primary",
        "resource_scope_ref": "scope:campaigns-active",
        "date_range": {"start_date": "2026-11-10", "end_date": "2026-11-10"},
    }
    resp = _call_wire(world.default_handler, deferred_method, params, req_id="def-1")
    assert resp == {"jsonrpc": "2.0", "id": "def-1", "error": {"code": -32603, "message": "Internal error"}}


def test_campaign_performance_projection_filtering_and_c92_hygiene(world: McpHandlerWorld) -> None:
    handler = world.default_handler
    method = "smart_ads.queries.get_campaign_performance_v1"
    resp = _call_wire(
        handler,
        method,
        {
            "tenant_ref": "tenant:ibvi",
            "binding_ref": "binding:meta-primary",
            "resource_scope_ref": "scope:campaigns-active",
            "date_range": {"start_date": "2026-11-10", "end_date": "2026-11-10"},
            "resource_refs": [_CAMP_A],
            "metric_refs": ["metric:clicks_v1", "metric:spend_v1"],
        },
        req_id=101,
    )
    res = resp["result"]
    assert res["$schema"] == "smart_ads/mcp_campaign_performance_result/v1"
    assert res["dataset_snapshot_locator"] == world.snap2_loc.to_dict()
    assert res["dataset_snapshot_digest"] == world.snap2.snapshot_digest
    assert len(res["rows"]) == 2
    expected_row_keys = {"fact_key", "value_type", "raw_numeric_value", "unit", "currency", "presence_status", "unknown_reason", "calculation_status"}
    for row in res["rows"]:
        assert set(row.keys()) == expected_row_keys
        assert row["fact_key"]["resource_ref"] == _CAMP_A
    out_of_scope_resp = _call_wire(
        handler,
        method,
        {
            "tenant_ref": "tenant:ibvi",
            "binding_ref": "binding:meta-primary",
            "resource_scope_ref": "scope:campaigns-active",
            "date_range": {"start_date": "2026-11-10", "end_date": "2026-11-10"},
            "resource_refs": [_CAMP_OUT],
        },
        req_id="oos-1",
    )
    assert out_of_scope_resp == {"jsonrpc": "2.0", "id": "oos-1", "error": {"code": -32603, "message": "Internal error"}}


def test_campaign_performance_rejects_uncovered_or_conflicting_inventories(world: McpHandlerWorld) -> None:
    scope_key = ("tenant:ibvi", "binding:meta-primary", "scope:campaigns-active")
    _, partial_inv_loc = _put_signed_obj(
        world.store,
        ExpectedResourceInventory(
            "inventory:conflict-001", world.reg_loc, world.reg_loc.content_digest, "tenant:ibvi",
            "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active",
            DateRange("2026-11-10", "2026-11-10", True),
            (ExpectedResourceKey("binding:meta-primary", "account:ibvi-01", _CAMP_A, "campaign", "2026-11-10"),),
        ),
        world.key_reg_loc,
    )
    conflict_handler = VerifiedStoreMcpReadHandler(
        world.build_index(scope_inventory_locators={scope_key: (world.eval_inv_loc, partial_inv_loc)})
    )
    method = "smart_ads.queries.get_campaign_performance_v1"
    conflict_resp = _call_wire(
        conflict_handler,
        method,
        {"tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary", "resource_scope_ref": "scope:campaigns-active", "date_range": {"start_date": "2026-11-10", "end_date": "2026-11-10"}},
        req_id="conf-1",
    )
    assert conflict_resp["error"] == {"code": -32603, "message": "Internal error"}
    uncovered_resp = _call_wire(
        VerifiedStoreMcpReadHandler(world.build_index()),
        method,
        {"tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary", "resource_scope_ref": "scope:campaigns-active", "date_range": {"start_date": "2026-10-01", "end_date": "2026-10-31"}},
        req_id="uncov-1",
    )
    assert uncovered_resp["error"] == {"code": -32603, "message": "Internal error"}


def test_intelligence_findings_zero_findings_and_filtered_projection(world: McpHandlerWorld) -> None:
    handler = world.default_handler
    method = "smart_ads.queries.get_intelligence_findings_v1"
    scope = {"tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary", "resource_scope_ref": "scope:campaigns-active"}
    zero_resp = _call_wire(handler, method, {**scope, "dataset_snapshot_locator": world.snap1_loc.to_dict()}, req_id="f-zero")["result"]
    assert zero_resp["$schema"] == "smart_ads/mcp_intelligence_findings_result/v1"
    assert zero_resp["findings"] == [] and zero_resp["mutation_recommendations_blocked"] is False
    assert zero_resp["derived_certification_status"] == "VERIFIED"

    all_s2 = _call_wire(handler, method, {**scope, "dataset_snapshot_locator": world.snap2_loc.to_dict()}, req_id="f-all")["result"]
    assert len(all_s2["findings"]) == 2 and all_s2["mutation_recommendations_blocked"] is True
    assert {f["finding_type"] for f in all_s2["findings"]} == {"restatement", "waste"}
    for f_dict in all_s2["findings"]:
        assert set(f_dict.keys()) == {"finding_key", "finding_type", "finding_status", "mutation_recommendation_blocked", "finding_digest"}

    waste_only = _call_wire(handler, method, {**scope, "dataset_snapshot_locator": world.snap2_loc.to_dict(), "finding_types": ["waste"]}, req_id="f-waste")["result"]
    assert len(waste_only["findings"]) == 1 and waste_only["findings"][0]["finding_type"] == "waste"
    assert waste_only["mutation_recommendations_blocked"] is True


@pytest.mark.parametrize(("cadence", "period_start"), [
    ("weekly", "2026-11-05"),
    ("weekly", "2026-11-03"),
    ("weekly", "2026-11-11"),
    ("daily", "2026-11-09"),
    ("weekly", "2026-11-31"),
    ("monthly", "2026-11-04"),
])
def test_invalid_summary_window_is_rejected_before_admission(
    world: McpHandlerWorld, cadence: str, period_start: str,
) -> None:
    method = "smart_ads.reports.generate_recurrent_summary_v1"
    params = {
        "tenant_ref": "tenant:ibvi",
        "binding_ref": "binding:meta-primary",
        "resource_scope_ref": "scope:campaigns-active",
        "dataset_snapshot_locator": world.snap2_loc.to_dict(),
        "cadence": cadence,
        "period_start_date": period_start,
        "period_end_date": "2026-11-10",
    }
    raw = canonicalize_jcs({"jsonrpc": "2.0", "id": "sum-invalid", "method": method, "params": params})
    outcome = handle_mcp_request_bytes(raw, _mcp_ctx(method), handler=world.default_handler)
    assert outcome.admitted_request is None
    assert outcome.rejection is not None
    assert loads_strict_json(outcome.wire_bytes)["error"]["code"] == -32602


def test_recurrent_summary_daily_weekly_and_missing_entry_rejection(world: McpHandlerWorld) -> None:
    handler = world.default_handler
    method = "smart_ads.reports.generate_recurrent_summary_v1"
    scope = {"tenant_ref": "tenant:ibvi", "binding_ref": "binding:meta-primary", "resource_scope_ref": "scope:campaigns-active"}
    daily = _call_wire(
        handler, method,
        {**scope, "dataset_snapshot_locator": world.snap2_loc.to_dict(), "cadence": "daily", "period_start_date": "2026-11-10", "period_end_date": "2026-11-10"},
        req_id="sum-d",
    )["result"]
    assert daily["$schema"] == "smart_ads/mcp_recurrent_summary_result/v1"
    assert daily["report_result"] == world.rep2.canonical_report_result.to_dict()

    weekly = _call_wire(
        handler, method,
        {**scope, "dataset_snapshot_locator": world.snap2_loc.to_dict(), "cadence": "weekly", "period_start_date": "2026-11-04", "period_end_date": "2026-11-10"},
        req_id="sum-w",
    )["result"]
    assert weekly["cadence"] == "weekly" and weekly["report_result"] == world.rep2.canonical_report_result.to_dict()

    missing = _call_wire(
        handler, method,
        {**scope, "dataset_snapshot_locator": world.snap1_loc.to_dict(), "cadence": "daily", "period_start_date": "2026-11-10", "period_end_date": "2026-11-10"},
        req_id="sum-miss",
    )
    assert missing == {"jsonrpc": "2.0", "id": "sum-miss", "error": {"code": -32603, "message": "Internal error"}}

