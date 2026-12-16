"""Hermetic PR 4 store seeders and portable fake DuckDB fixtures."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
from pathlib import Path
from typing import Any

from smart_ads.adapters.storage.object_store import FilesystemCellObjectStore
from smart_ads.adapters.storage.parquet import StdlibParquetLandingCodec
from smart_ads.analytics.cells import AnalysisResultSchema, ResultColumn, TaggedScalarCell
from smart_ads.analytics.intelligence import EvaluationContext, METRIC_WINDOW_COLUMNS
from smart_ads.analytics.policy import AnalysisPolicy, EvaluationScope
from smart_ads.analytics.replay_bundle import (
    AnalysisReplayInputBundle, DuckDbBinaryObjectLocator, DuckDbQueryDefinition, DuckDbSessionSetting,
)
from smart_ads.analytics.reporting import REPORT_EXECUTION_SCHEMA, derive_snapshot_restatement_history
from smart_ads.application.curation_pipeline import (
    GlobalDatasetCatalogService, build_sanitized_candidate_fact_set,
    materialize_parquet_generation, publish_dataset_snapshot,
)
from smart_ads.contracts import (
    AdmittedCollection, ArtifactLocator, CanonicalQueryContract, CollectionResult, DateRange,
    FactKey, NormalizedCollectionFact, P1Integrity, PurposePrerequisiteLocators, RetrievalContext,
    TransportOutcome, compute_normalized_fact_set_digest, project_collection_fact_to_landing_row,
)
from smart_ads.contracts.consumer import IbviAdsDelegationContext
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectProof, ExecutionReceipt, ProviderCallTarget,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance, compute_git_blob_oid
from smart_ads.contracts.operational_evidence import (
    AlgorithmProvenanceIdentity, OperationalReadEvidence, SanitizedCandidateFactSet,
)
from smart_ads.domain import (
    FORBIDDEN_PIPEBOARD_ARGUMENTS, PINNED_LEGACY_COMMIT, PINNED_LEGACY_REPO, PINNED_PIPEBOARD_D26_SPECS,
    PIPEBOARD_PHASE1_METRIC_SOURCE_MAPPINGS, ActivePartitionHead, AuthorizedScopeRelation,
    CatalogCasRequestProjection, CurationExecution, DatasetCatalog, DatasetCatalogCutReceipt,
    DatasetCatalogGenesisConsumptionRecord, DatasetCatalogGenesisRecord, DatasetSnapshot,
    DriverCapabilityEntry, ExpectedResourceInventory, ExpectedResourceKey, GenerationManifest,
    LegacySourcePacket, PinnedGitArtifactMember, PinnedUpstreamReference, PipeboardPhase1Contract,
    PipeboardTransportLimits, PrivateRegistrySnapshot, RegistryBinding, compute_curation_window,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from tests.contract._s12_prereqs import build_s12_prereqs
from tests.governance._pr45_fixtures import make_ed25519_signer, sign_and_store_envelope, signer_for_schema

CAMP_A = "resource:" + ("a" * 52)
METRICS_3 = ("metric:clicks_v1", "metric:impressions_v1", "metric:spend_v1")
METRIC_UKEY = ("metric_semantic_ref", "resource_ref", "window_end_date", "window_start_date")
METRIC_ORDER = ("resource_ref", "window_start_date", "window_end_date", "metric_semantic_ref")
LIVE_METRICS_SQL = (
    "SELECT resource_ref, DATE '2026-11-08' AS window_start_date, "
    "DATE '2026-11-10' AS window_end_date, metric_semantic_ref, "
    "'provider_observation' AS metric_origin, 'observed' AS presence_status, "
    "'not_applicable' AS calculation_status, NULL::VARCHAR AS unknown_reason, "
    "MAX(value_type) AS value_type, CAST(SUM(CAST(raw_numeric_value AS BIGINT)) AS BIGINT) "
    "AS raw_numeric_value, MAX(unit) AS unit, MAX(currency) AS currency "
    "FROM __smart_ads_landing WHERE metric_date BETWEEN '2026-11-08' AND '2026-11-10' "
    "AND metric_semantic_ref IN ('metric:clicks_v1', 'metric:spend_v1') "
    "GROUP BY resource_ref, metric_semantic_ref"
)


def fake_duckdb_sh_bytes(
    *, version: str = "1.2.1", describe_rows: Sequence[Mapping[str, Any]], query_rows: Sequence[Mapping[str, Any]]
) -> bytes:
    """Build a pure POSIX `/bin/sh` fake DuckDB binary compatible with macOS & Linux PATH=/usr/bin:/bin."""
    desc_json = json.dumps(list(describe_rows), separators=(",", ":"))
    rows_json = json.dumps(list(query_rows), separators=(",", ":"))
    lines = [
        "#!/bin/sh",
        'if [ "$1" = "--version" ]; then',
        f"  printf 'v{version} 0000000000\\n'",
        "  exit 0",
        "fi",
        'sql_file=""',
        "while [ $# -gt 0 ]; do",
        '  if [ "$1" = "-f" ]; then shift; sql_file="$1"; fi',
        "  shift",
        "done",
        "is_desc=0",
        'if [ -n "$sql_file" ]; then',
        "  while IFS= read -r line; do",
        '    case "$line" in *"DESCRIBE ("*) is_desc=1;; esac',
        '  done < "$sql_file"',
        "fi",
        'if [ "$is_desc" = "1" ]; then',
        f"  printf '%s\\n' '{desc_json}'",
        "  exit 0",
        "fi",
        f"printf '%s\\n' '{rows_json}'",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def default_duckdb_rows() -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Return METRIC_WINDOW_COLUMNS DESCRIBE metadata and projected query rows for `CAMP_A`."""
    duck_types = {
        "opaque_ref": "VARCHAR", "date": "DATE", "utf8": "VARCHAR", "int64": "BIGINT",
    }
    desc = [{"column_name": n, "column_type": duck_types[t]} for n, t, _ in METRIC_WINDOW_COLUMNS]
    rows = [
        {
            "c0": CAMP_A, "c1": "2026-11-08", "c2": "2026-11-10", "c3": "metric:clicks_v1",
            "c4": "provider_observation", "c5": "observed", "c6": "not_applicable", "c7": None,
            "c8": "int64_count", "c9": "0", "c10": "count", "c11": None,
        },
        {
            "c0": CAMP_A, "c1": "2026-11-08", "c2": "2026-11-10", "c3": "metric:spend_v1",
            "c4": "provider_observation", "c5": "observed", "c6": "not_applicable", "c7": None,
            "c8": "int64_minor_currency", "c9": "5000", "c10": "minor_currency", "c11": "BRL",
        },
    ]
    return desc, rows


def store_p1_env(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], schema: str, env: Mapping[str, Any], *, signed: bool
) -> tuple[dict[str, Any], ArtifactLocator]:
    if signed:
        signer = signer_for_schema(signer, schema, env.get("action"))
        return sign_and_store_envelope(
            store, env, signer["priv_pem"], registry_locator=signer["reg_locator"], key_id=signer["key_id"]
        )
    clean = {k: v for k, v in env.items() if k != "integrity"}
    return clean, store.put_json_artifact(schema, clean)


def store_model(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], obj: Any, *, signed: bool
) -> tuple[Any, ArtifactLocator]:
    raw, loc = store_p1_env(store, signer, obj.SCHEMA, obj.to_dict(), signed=signed)
    return type(obj).from_dict(raw, require_signed=signed), loc


def _store_git_prov(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], path: str, raw: bytes, *, signed: bool
) -> tuple[GitArtifactProvenance, ArtifactLocator]:
    prov = GitArtifactProvenance(
        "aiconnai/smart-ads", "b" * 40, path, compute_git_blob_oid(raw),
        "sha256:" + hashlib.sha256(raw).hexdigest(), "2026-11-11T03:00:00Z",
    )
    return store_model(store, signer, prov, signed=signed)


def _prereq_result_body(result_schema: str, run_loc: ArtifactLocator) -> dict[str, Any]:
    """Complete closed core body (no integrity) for a pre-cutover effect result (ADR-0001 §12.7)."""
    common = {
        "$schema": result_schema, "migration_run_context_locator": run_loc.to_dict(),
        "tenant_ref": "tenant:ibvi", "cell_ref": "cell:ibvi-primary",
        "verification_status": "VERIFIED", "verified_at_utc": "2026-11-10T00:02:00Z",
    }
    if result_schema == "smart_ads/workload_identity_execution_result/v1":
        return {
            **common, "workload_identity_spec_digest": "sha256:" + ("a" * 64),
            "provisioned_principal_ref": "principal:workload-01",
        }
    if result_schema == "smart_ads/deployment_config_execution_result/v1":
        return {
            **common, "deployment_configuration_digest": "sha256:" + ("d" * 64),
            "target_runtime_ref": "runtime:hermes-prod", "consumer_repository": "limaronaldo/hermes-ronaldo",
            "consumer_commit_sha": "c" * 40, "deployed_release_id": "release:hermes-001",
            "runtime_binary_sha256": "sha256:" + ("c" * 64),
        }
    raise ValueError(f"unsupported pre-cutover result schema: {result_schema}")


def _store_prereq_effect(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator,
    *, action: str, slot: str, subject_kind: str, result_schema: str, tag: str, signed: bool,
) -> ArtifactLocator:
    _, res_loc = store_p1_env(store, signer, result_schema, _prereq_result_body(result_schema, run_loc), signed=signed)
    subj = {"subject_kind": subject_kind, "migration_run_context_locator": run_loc.to_dict(), "tag": tag}
    nonce = f"nonce-pr4-{tag}"
    _, a_loc = store_p1_env(store, signer, AuthorizationReceipt.SCHEMA, {
        "$schema": AuthorizationReceipt.SCHEMA, "authorization_id": f"auth:{tag}",
        "migration_run_context_locator": run_loc.to_dict(), "action": action, "dag_slot": slot,
        "subject": subj, "parameters_digest": "sha256:" + ("1" * 64), "predecessor_locators": [],
        "approving_principal_ref": "principal:ops-01", "issued_at_utc": "2026-11-10T00:00:00Z",
        "valid_until_utc": "2026-11-12T00:00:00Z", "single_use_nonce": nonce,
    }, signed=signed)
    _, rv_loc = store_p1_env(store, signer, AuthorizationReservationRecord.SCHEMA, {
        "$schema": AuthorizationReservationRecord.SCHEMA, "reservation_id": f"rv:{tag}",
        "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": a_loc.to_dict(),
        "authorization_receipt_digest": a_loc.content_digest, "single_use_nonce": nonce, "action": action,
        "dag_slot": slot, "subject": subj, "reservation_status": "consumed", "in_doubt_reason": None,
        "reserved_at_utc": "2026-11-10T00:01:00Z",
    }, signed=signed)
    _, ex_loc = store_p1_env(store, signer, ExecutionReceipt.SCHEMA, {
        "$schema": ExecutionReceipt.SCHEMA, "execution_id": f"ex:{tag}",
        "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": a_loc.to_dict(),
        "reservation_locator": rv_loc.to_dict(), "single_use_nonce": nonce, "action": action,
        "dag_slot": slot, "subject": subj, "execution_status": "succeeded",
        "action_result_locator": res_loc.to_dict(), "executed_at_utc": "2026-11-10T00:02:00Z",
    }, signed=signed)
    _, cn_loc = store_p1_env(store, signer, AuthorizationConsumptionRecord.SCHEMA, {
        "$schema": AuthorizationConsumptionRecord.SCHEMA, "consumption_id": f"cn:{tag}",
        "migration_run_context_locator": run_loc.to_dict(), "authorization_locator": a_loc.to_dict(),
        "authorization_receipt_digest": a_loc.content_digest, "reservation_locator": rv_loc.to_dict(),
        "execution_locator": ex_loc.to_dict(), "single_use_nonce": nonce, "action": action,
        "dag_slot": slot, "consumption_status": "consumed", "consumed_at_utc": "2026-11-10T00:02:00Z",
    }, signed=signed)
    _, pf_loc = store_p1_env(store, signer, EffectProof.SCHEMA, {
        "$schema": EffectProof.SCHEMA, "effect_proof_id": f"pf:{tag}",
        "migration_run_context_locator": run_loc.to_dict(), "action": action, "dag_slot": slot,
        "authorization_locator": a_loc.to_dict(), "reservation_locator": rv_loc.to_dict(),
        "execution_locator": ex_loc.to_dict(), "consumption_locator": cn_loc.to_dict(),
        "action_result_locator": res_loc.to_dict(), "verified_at_utc": "2026-11-10T00:03:00Z",
    }, signed=signed)
    return pf_loc


def _store_driver_and_registry(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], *, signed: bool
) -> tuple[ArtifactLocator, ArtifactLocator, ArtifactLocator]:
    members = []
    for role, path, blob_oid, file_sha in PINNED_PIPEBOARD_D26_SPECS:
        gp = GitArtifactProvenance(PINNED_LEGACY_REPO, PINNED_LEGACY_COMMIT, path, blob_oid, file_sha, "2026-11-10T00:00:00Z")
        _, m_loc = store_model(store, signer, gp, signed=signed)
        members.append(PinnedGitArtifactMember(role, PINNED_LEGACY_REPO, PINNED_LEGACY_COMMIT, path, blob_oid, file_sha, m_loc))
    contract = PipeboardPhase1Contract(
        "driver-contract:pipeboard-phase1-v1", "pipeboard_hosted",
        LegacySourcePacket(PINNED_LEGACY_REPO, PINNED_LEGACY_COMMIT, tuple(members)),
        PinnedUpstreamReference(), PipeboardTransportLimits(forbidden_arguments=FORBIDDEN_PIPEBOARD_ARGUMENTS),
        dict(PIPEBOARD_PHASE1_METRIC_SOURCE_MAPPINGS),
    )
    _, driver_loc = store_model(store, signer, contract, signed=signed)
    cap = DriverCapabilityEntry("cap:meta_daily_campaign_v1", "1.0.0", "pipeboard_hosted", driver_loc, driver_loc.content_digest, "scope:campaigns-active", "live_certified", METRICS_3)
    reg = PrivateRegistrySnapshot(
        "registry-snapshot:ibvi-001", "tenant:ibvi", "2026-11-10T00:00:00Z", "2026-11-15T00:00:00Z",
        "hmac-sha256-b32-v1", "key:tenant-ibvi-hmac-v1",
        (RegistryBinding("binding:meta-primary", "account:ibvi-01", "provider:pipeboard", "meta", "BRL", "pipeboard_hosted"),),
        (AuthorizedScopeRelation("front:pinna", "profile:pinna", "binding:meta-primary", "scope:campaigns-active"),),
        (cap,),
    )
    _, reg_loc = store_model(store, signer, reg, signed=signed)
    _, clock_loc = store_model(store, signer, ClockAttestation("clock:att-001", "2026-11-11T03:00:00.000000Z", 250, "2026-11-11T02:59:50Z", "2026-11-11T03:00:30Z", 30), signed=signed)
    return reg_loc, driver_loc, clock_loc


def _stored_prereq_locs(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator,
    driver_loc: ArtifactLocator, *, signed: bool,
) -> dict[str, ArtifactLocator]:
    """Real Gate-3 / activation / step2 artifacts plus placeholder slots for the remaining prerequisites."""
    real = build_s12_prereqs(
        run_loc, signer["reg_locator"], driver_loc,
        put_model=lambda obj: store_model(store, signer, obj, signed=signed)[1],
        put_env=lambda sch, body: store_p1_env(store, signer, sch, {"$schema": sch, **body}, signed=signed)[1],
        put_bytes=store.put_bytes,
    )
    slots = {
        k: store_p1_env(store, signer, sch, {"$schema": sch, "migration_run_context_locator": run_loc.to_dict(), "slot": k}, signed=signed)[1]
        for k, sch in (
            ("head", "smart_ads/live_certification_head/v1"),
            ("trans", "smart_ads/live_certification_transition/v1"),
            ("cert", "smart_ads/live_certification_certificate/v1"),
        )
    }
    return {**real, **slots}


def _build_prereqs_and_registry(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator, *, signed: bool
) -> tuple[PurposePrerequisiteLocators, ArtifactLocator, ArtifactLocator, ArtifactLocator]:
    reg_loc, driver_loc, clock_loc = _store_driver_and_registry(store, signer, signed=signed)
    p_locs = _stored_prereq_locs(store, signer, run_loc, driver_loc, signed=signed)
    _, deleg_loc = store_model(store, signer, IbviAdsDelegationContext(
        "/ibvi-ads", "conductor:hermes", "front:pinna", "profile:pinna", "tenant:ibvi",
        "binding:meta-primary", "scope:campaigns-active", "smart_ads.queries.get_campaign_performance_v1",
        "sha256:" + ("8" * 64), "2026-11-11T02:55:00Z", "2026-11-11T04:00:00Z", "nonce-pr4-deleg",
    ), signed=signed)
    wi_pf = _store_prereq_effect(store, signer, run_loc, action="workload_identity_provision", slot="workload_identity_effect_proof", subject_kind="workload_identity_target", result_schema="smart_ads/workload_identity_execution_result/v1", tag="wi", signed=signed)
    dp_pf = _store_prereq_effect(store, signer, run_loc, action="deployment_config_apply", slot="deployment_config_effect_proof", subject_kind="deployment_target", result_schema="smart_ads/deployment_config_execution_result/v1", tag="dp", signed=signed)
    prereqs = PurposePrerequisiteLocators(
        purpose="operational_read", legacy_step2_evidence_locator=p_locs["step2"],
        live_read_activation_receipt_locator=p_locs["act"], live_certification_head_locator=p_locs["head"],
        live_certification_transition_locator=p_locs["trans"], live_certification_certificate_locator=p_locs["cert"],
        gate3_operational_renewal_locator=p_locs["gate3"], workload_identity_effect_proof_locator=wi_pf,
        deployment_effect_proof_locator=dp_pf, delegation_context_locator=deleg_loc,
    )
    return prereqs, reg_loc, driver_loc, clock_loc


def _make_facts(metric_date: str, *, clicks_val: str) -> tuple[NormalizedCollectionFact, ...]:
    fk_c = FactKey("binding:meta-primary", "account:ibvi-01", CAMP_A, "campaign", metric_date, "metric:clicks_v1", "source-metric:provider:pipeboard.clicks:v1", "attribution:not_applicable", "breakdown:none")
    fk_i = FactKey("binding:meta-primary", "account:ibvi-01", CAMP_A, "campaign", metric_date, "metric:impressions_v1", "source-metric:provider:pipeboard.impressions:v1", "attribution:not_applicable", "breakdown:none")
    fk_s = FactKey("binding:meta-primary", "account:ibvi-01", CAMP_A, "campaign", metric_date, "metric:spend_v1", "source-metric:provider:pipeboard.spend:v1", "attribution:not_applicable", "breakdown:none")
    facts = (
        NormalizedCollectionFact(fk_c, "observed", "int64_count", clicks_val, "count", None),
        NormalizedCollectionFact(fk_i, "observed", "int64_count", "200", "count", None),
        NormalizedCollectionFact(fk_s, "observed", "int64_minor_currency", "5000", "minor_currency", "BRL"),
    )
    return compute_normalized_fact_set_digest(facts)[0]


def _store_op_read(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator,
    prereqs: PurposePrerequisiteLocators, reg_loc: ArtifactLocator, driver_loc: ArtifactLocator,
    clock_loc: ArtifactLocator, *, metric_date: str, tag: str, clicks_val: str, collected_at: str, signed: bool,
) -> tuple[ArtifactLocator, ArtifactLocator]:
    dr = DateRange(metric_date, metric_date, True)
    cqc = CanonicalQueryContract("tenant:ibvi", "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active", "meta", "previous_local_day", dr, "America/Sao_Paulo", "2026a", "campaign", METRICS_3, ("cap:meta_daily_campaign_v1",))
    _, adm_loc = store_model(store, signer, AdmittedCollection(
        f"admission:{tag}", "operational_read", "sha256:" + ("5" * 64), "tenant:ibvi", "binding:meta-primary",
        "account:ibvi-01", "scope:campaigns-active", "campaign", ("cap:meta_daily_campaign_v1",),
        "2026-11-11T03:00:00Z", clock_loc, 250, "2026a", "America/Sao_Paulo", dr, reg_loc,
        reg_loc.content_digest, "BRL", "pipeboard_hosted", driver_loc, driver_loc.content_digest,
        "sha256:" + ("6" * 64), cqc, cqc.canonical_query_digest, prereqs, ("operational_provider_read",),
    ), signed=signed)
    _, inv_loc = store_model(store, signer, ExpectedResourceInventory(
        f"inventory:{tag}", reg_loc, reg_loc.content_digest, "tenant:ibvi", "binding:meta-primary",
        "account:ibvi-01", "scope:campaigns-active", dr,
        (ExpectedResourceKey("binding:meta-primary", "account:ibvi-01", CAMP_A, "campaign", metric_date),),
    ), signed=signed)
    facts = _make_facts(metric_date, clicks_val=clicks_val)
    _, f_dig = compute_normalized_fact_set_digest(facts)
    rctx = RetrievalContext(collected_at, f"observation:{tag}", "pipeboard-0.1.0", "1.0.0")
    cands = tuple(sorted((project_collection_fact_to_landing_row(f, rctx) for f in facts), key=lambda r: r.candidate_sort_key_jcs()))
    transport = TransportOutcome(True, 200, True, True, False, True, False, False, False, False, False)
    _, res_loc = store_model(store, signer, CollectionResult(
        adm_loc, adm_loc.content_digest, "operational", reg_loc, reg_loc.content_digest,
        ("cap:meta_daily_campaign_v1",), ("cap:meta_daily_campaign_v1",), rctx, transport, cands, facts, f_dig, (),
    ), signed=signed)
    subj = ProviderCallTarget(run_loc, adm_loc, "operational", "provider-target:pipeboard", cqc.canonical_query_digest, reg_loc, "tenant:ibvi", "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active", prereqs.delegation_context_locator)
    nonce = f"nonce-op-{tag}"
    _, a_loc = store_model(store, signer, AuthorizationReceipt(f"auth:{tag}", run_loc, "provider_operational_read", "operational_provider_read_effect_proof", subj, "sha256:" + ("7" * 64), (adm_loc,), "principal:op-01", "2026-11-11T03:00:00Z", "2026-11-11T04:00:00Z", nonce), signed=signed)
    _, rv_loc = store_model(store, signer, AuthorizationReservationRecord(f"rv:{tag}", run_loc, a_loc, a_loc.content_digest, nonce, "provider_operational_read", "operational_provider_read_effect_proof", subj, "consumed", None, "2026-11-11T03:01:00Z"), signed=signed)
    _, ex_loc = store_model(store, signer, ExecutionReceipt(f"ex:{tag}", run_loc, a_loc, rv_loc, nonce, "provider_operational_read", "operational_provider_read_effect_proof", subj, "succeeded", res_loc, "2026-11-11T03:02:00Z"), signed=signed)
    _, cn_loc = store_model(store, signer, AuthorizationConsumptionRecord(f"cn:{tag}", run_loc, a_loc, a_loc.content_digest, rv_loc, ex_loc, nonce, "provider_operational_read", "operational_provider_read_effect_proof", "consumed", "2026-11-11T03:02:00Z"), signed=signed)
    _, pf_loc = store_model(store, signer, EffectProof(f"pf:{tag}", run_loc, "provider_operational_read", "operational_provider_read_effect_proof", a_loc, rv_loc, ex_loc, cn_loc, res_loc, "2026-11-11T03:03:00Z"), signed=signed)
    _, ev_loc = store_model(store, signer, OperationalReadEvidence(run_loc, "tenant:ibvi", "binding:meta-primary", "account:ibvi-01", "scope:campaigns-active", cqc.canonical_query_digest, reg_loc, reg_loc.content_digest, inv_loc, adm_loc, adm_loc.content_digest, res_loc, res_loc.content_digest, f_dig, a_loc, rv_loc, ex_loc, cn_loc, pf_loc), signed=signed)
    return ev_loc, inv_loc


def _build_gen(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator,
    reg_loc: ArtifactLocator, san_alg: AlgorithmProvenanceIdentity, cur_alg: AlgorithmProvenanceIdentity,
    *, tag: str, mode: str, date_str: str, ev_loc: ArtifactLocator, genesis_loc: ArtifactLocator | None,
    base_cat_loc: ArtifactLocator, snap_loc: ArtifactLocator | None, cut_loc: ArtifactLocator | None,
    signed: bool,
) -> tuple[GenerationManifest, ArtifactLocator]:
    codec = StdlibParquetLandingCodec()
    raw_cs = build_sanitized_candidate_fact_set(
        migration_run_context_locator=run_loc, sanitization_algorithm_identity=san_alg,
        store=store, evidence_locators=(ev_loc,), require_signed_inputs=signed,
    )
    _, cs_loc = store_model(store, signer, raw_cs, signed=signed)
    win = compute_curation_window(date_str, "America/Sao_Paulo", "2026a", 1)
    cur = CurationExecution(
        run_loc, f"cur:{tag}", mode, date_str, "America/Sao_Paulo", "2026a", 1, win, cs_loc, cur_alg,  # type: ignore[arg-type]
        genesis_loc if mode == "genesis" else None, base_cat_loc, snap_loc, cut_loc, (), "2026-11-11T03:05:00Z",
    )
    _, cur_loc = store_model(store, signer, cur, signed=signed)
    raw_gm, _ = materialize_parquet_generation(
        generation_id=f"gen:{tag}", created_at_utc="2026-11-11T03:06:00Z",
        registry_snapshot_locator=reg_loc, curation_locator=cur_loc, store=store, parquet_codec=codec,
    )
    return store_model(store, signer, raw_gm, signed=signed)


def _commit_cut(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], svc: GlobalDatasetCatalogService,
    run_loc: ArtifactLocator, *, idx: int, gm: GenerationManifest, gm_loc: ArtifactLocator,
    genesis_loc: ArtifactLocator | None, signed: bool,
) -> tuple[DatasetSnapshot, ArtifactLocator, ArtifactLocator]:
    old_loc, old_cat = svc.current_head()
    new_head = ActivePartitionHead(gm.partition_key, 1, gm_loc)
    heads = tuple(sorted((*old_cat.partition_heads, new_head), key=lambda h: h.partition_key.encode("utf-8")))
    ts = f"2026-11-11T03:0{6 + idx}:00Z"
    uint = P1Integrity(signer["key_id"], signer["reg_locator"]) if signed else None
    cat_s, _ = store_model(store, signer, DatasetCatalog(f"catalog:{idx}", "cell:ibvi-primary", idx, ts, heads), signed=signed)
    cons_s = None if genesis_loc is None else store_model(
        store, signer, DatasetCatalogGenesisConsumptionRecord(
            genesis_loc, genesis_loc.content_digest, old_loc, old_loc.content_digest,
            cat_s.locator(), cat_s.locator().content_digest, f"cut:{idx}", f"lin:{idx}", ts,
        ), signed=signed,
    )[0]
    proj = CatalogCasRequestProjection("add_partition", old_cat.catalog_epoch, old_loc.content_digest, gm.partition_key, 1, gm_loc)
    rec_s, _ = store_model(
        store, signer, DatasetCatalogCutReceipt(
            f"cut:{idx}", "cell:ibvi-primary", run_loc, old_loc, old_loc.content_digest, old_cat.catalog_epoch,
            cat_s.locator(), cat_s.locator().content_digest, idx, proj, f"lin:{idx}", ts,
            genesis_loc, None if genesis_loc is None else genesis_loc.content_digest,
            None if cons_s is None else cons_s.locator(), None if cons_s is None else cons_s.locator().content_digest,
        ), signed=signed,
    )
    _, _, _, rec_loc = svc.commit_partition_cut(
        cut_id=f"cut:{idx}", cas_linearization_id=f"lin:{idx}", committed_at_utc=ts,
        expected_old_catalog_locator=old_loc, expected_old_catalog_epoch=old_cat.catalog_epoch,
        generation_manifest_locator=gm_loc, new_catalog_id=f"catalog:{idx}", genesis_record_locator=genesis_loc,
        consumption_integrity=None if cons_s is None else cons_s.integrity,
        catalog_integrity=cat_s.integrity, receipt_integrity=rec_s.integrity,
    )
    raw_snap, _ = publish_dataset_snapshot(snapshot_id=f"snapshot:{idx}", created_at=ts, cut_receipt_locator=rec_loc, store=store, integrity=uint)
    snap_s, snap_loc = store_model(store, signer, raw_snap, signed=signed)
    return snap_s, snap_loc, rec_loc


def _init_catalog_cuts(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], run_loc: ArtifactLocator,
    reg_loc: ArtifactLocator, prereqs: PurposePrerequisiteLocators, driver_loc: ArtifactLocator,
    clock_loc: ArtifactLocator, *, signed: bool,
) -> dict[str, Any]:
    sp, sp_loc = _store_git_prov(store, signer, "src/smart_ads/application/curation_pipeline.py", b"# sanitize", signed=signed)
    cp, cp_loc = _store_git_prov(store, signer, "src/smart_ads/domain/curation.py", b"# curate", signed=signed)
    san_alg = AlgorithmProvenanceIdentity("algorithm:sanitize-v1", "1.0.0", sp_loc, sp.repository, sp.commit_sha, sp.path, sp.git_blob_oid, sp.file_content_sha256, "cpython-3.12", SanitizedCandidateFactSet.SCHEMA)
    cur_alg = AlgorithmProvenanceIdentity("algorithm:curate-v1", "1.0.0", cp_loc, cp.repository, cp.commit_sha, cp.path, cp.git_blob_oid, cp.file_content_sha256, "cpython-3.12", CurationExecution.SCHEMA)
    _, epoch0_loc = store_model(store, signer, DatasetCatalog("catalog:0", "cell:ibvi-primary", 0, "2026-11-10T00:00:00Z", ()), signed=signed)
    _, genesis_loc = store_model(store, signer, DatasetCatalogGenesisRecord("genesis:001", "cell:ibvi-primary", run_loc, epoch0_loc, epoch0_loc.content_digest, "authority:root", "2026-11-10T00:01:00Z"), signed=signed)
    svc = GlobalDatasetCatalogService(store, epoch0_loc, parquet_codec=StdlibParquetLandingCodec(), require_signed=signed)
    ev1_loc, _ = _store_op_read(store, signer, run_loc, prereqs, reg_loc, driver_loc, clock_loc, metric_date="2026-10-31", tag="oct", clicks_val="10", collected_at="2026-11-01T03:02:00.000000Z", signed=signed)
    gm1, gm1_loc = _build_gen(store, signer, run_loc, reg_loc, san_alg, cur_alg, tag="oct", mode="genesis", date_str="2026-10-31", ev_loc=ev1_loc, genesis_loc=genesis_loc, base_cat_loc=epoch0_loc, snap_loc=None, cut_loc=None, signed=signed)
    snap1, snap1_loc, cut1_loc = _commit_cut(store, signer, svc, run_loc, idx=1, gm=gm1, gm_loc=gm1_loc, genesis_loc=genesis_loc, signed=signed)
    ev2_loc, _ = _store_op_read(store, signer, run_loc, prereqs, reg_loc, driver_loc, clock_loc, metric_date="2026-11-10", tag="nov", clicks_val="0", collected_at="2026-11-11T03:02:00.000000Z", signed=signed)
    gm2, gm2_loc = _build_gen(store, signer, run_loc, reg_loc, san_alg, cur_alg, tag="nov", mode="incremental", date_str="2026-11-10", ev_loc=ev2_loc, genesis_loc=None, base_cat_loc=snap1.dataset_catalog_locator, snap_loc=snap1_loc, cut_loc=cut1_loc, signed=signed)
    snap2, snap2_loc, cut2_loc = _commit_cut(store, signer, svc, run_loc, idx=2, gm=gm2, gm_loc=gm2_loc, genesis_loc=None, signed=signed)
    return {
        "gm1": gm1, "gm1_loc": gm1_loc, "gm2": gm2, "gm2_loc": gm2_loc,
        "snap1": snap1, "snap1_loc": snap1_loc, "snap2": snap2, "snap2_loc": snap2_loc,
        "cut1_loc": cut1_loc, "cut2_loc": cut2_loc,
    }


def _init_analytics_bundle(
    store: FilesystemCellObjectStore, signer: Mapping[str, Any], cat_state: dict[str, Any],
    run_loc: ArtifactLocator, reg_loc: ArtifactLocator, duckdb_bytes: bytes, engine_version: str, *, signed: bool,
) -> dict[str, Any]:
    pol = AnalysisPolicy.from_dict({
        "$schema": "smart_ads/analysis_policy/v1", "policy_id": "policy:waste-v1", "policy_version": "1",
        "tenant_ref": "tenant:ibvi",
        "applicability_scope": {"resource_scope_ref": "scope:campaigns-active", "resource_level": "campaign", "ad_platform_ref": "meta", "currency": "BRL"},
        "validity": {"valid_from_utc": "2026-01-01T00:00:00.000000Z", "valid_until_utc": "2027-01-01T00:00:00.000000Z"},
        "rules": [{"rule_id": "rule:waste-3d", "rule_type": "waste", "window_days": 3, "spend_metric_ref": "metric:spend_v1", "outcome_metric_ref": "metric:clicks_v1", "min_spend_minor": "1000", "max_outcome_count": "0"}],
    })
    policy, policy_loc = store_model(store, signer, pol, signed=signed)
    cols = tuple(ResultColumn(n, t, nl) for n, t, nl in METRIC_WINDOW_COLUMNS)
    metrics_schema, schema_loc = store_model(store, signer, AnalysisResultSchema("relation", cols, METRIC_UKEY), signed=signed)
    eval_inv, inv_loc = store_model(store, signer, ExpectedResourceInventory(
        "inventory:eval-001", reg_loc, reg_loc.content_digest, "tenant:ibvi", "binding:meta-primary",
        "account:ibvi-01", "scope:campaigns-active", DateRange("2026-11-01", "2026-11-10", True),
        (ExpectedResourceKey("binding:meta-primary", "account:ibvi-01", CAMP_A, "campaign", "2026-11-10"),),
    ), signed=signed)
    rp, rp_loc = _store_git_prov(store, signer, "src/smart_ads/analytics/reporting.py", b"# render", signed=signed)
    _, tmpl_loc = _store_git_prov(store, signer, "src/smart_ads/analytics/template.json", b'{"v":1}', signed=signed)
    render_alg = AlgorithmProvenanceIdentity("algorithm:render-v1", "1.0.0", rp_loc, rp.repository, rp.commit_sha, rp.path, rp.git_blob_oid, rp.file_content_sha256, "cpython-3.12", REPORT_EXECUTION_SCHEMA)
    store.put_bytes(duckdb_bytes)
    q_m = DuckDbQueryDefinition("result:metrics", "query:metrics", LIVE_METRICS_SQL, schema_loc, "relation", cols, METRIC_UKEY, METRIC_ORDER)
    bundle = AnalysisReplayInputBundle(
        "bundle:pr4-001", run_loc, cat_state["snap2_loc"], engine_version,
        DuckDbBinaryObjectLocator.for_binary_bytes(duckdb_bytes), (),
        (DuckDbSessionSetting("threads", TaggedScalarCell("int64", "1")),), (),
        (q_m,), policy_loc, (tmpl_loc,),
    )
    _, bundle_loc = store_model(store, signer, bundle, signed=signed)
    codec = StdlibParquetLandingCodec()
    all_rows = tuple(
        r for gm in (cat_state["gm1"], cat_state["gm2"]) for pq in gm.parquet_object_locators
        for r in codec.decode_and_verify_landing_rows(store.get_bytes(pq.object_ref, expected_size_bytes=pq.size_bytes), expected_partition_key=pq.partition_key)
    )
    eval_ctx = EvaluationContext(
        policy, EvaluationScope("tenant:ibvi", "scope:campaigns-active", "campaign", "meta", "BRL"),
        "2026-11-11T03:15:00.000000Z", "2026-11-10", 1, "2026-11-10", eval_inv, "result:metrics",
        derive_snapshot_restatement_history(eval_inv, all_rows),
    )
    return {
        "policy": policy, "policy_loc": policy_loc, "metrics_schema": metrics_schema,
        "schema_loc": schema_loc, "eval_inv": eval_inv, "inv_loc": inv_loc,
        "tmpl_loc": tmpl_loc, "render_alg": render_alg, "bundle_loc": bundle_loc,
        "eval_ctx": eval_ctx,
    }


def _make_ret_compatible_signer(tmp_dir: Path, store: FilesystemCellObjectStore) -> dict[str, Any]:
    signer = dict(make_ed25519_signer(tmp_dir / "keys", store))
    reg_no_int = {k: v for k, v in signer["registry"].items() if k != "integrity"}
    reg_loc = store.put_json_artifact("smart_ads/key_authorization_registry/v1", reg_no_int)
    signer["reg_locator"] = reg_loc
    signer["registry"] = reg_no_int
    return signer


def seed_pr4_store(
    tmp_dir: Path,
    *,
    signed: bool = True,
    duckdb_bytes: bytes | None = None,
    engine_version: str = "1.2.1",
    sign_registry: bool = True,
) -> dict[str, Any]:
    """Seed a complete PR 4 `FilesystemCellObjectStore` ready for all 5 PR 4 CLI commands."""
    store_root = tmp_dir / "store"
    store = FilesystemCellObjectStore(store_root)
    signer = (
        make_ed25519_signer(tmp_dir / "keys", store)
        if sign_registry
        else _make_ret_compatible_signer(tmp_dir, store)
    )
    _, run_loc = store_p1_env(store, signer, "smart_ads/migration_run_context/v1", {"$schema": "smart_ads/migration_run_context/v1", "run_id": "run:pr4-001"}, signed=signed)
    prereqs, reg_loc, driver_loc, clock_loc = _build_prereqs_and_registry(store, signer, run_loc, signed=signed)
    cat_state = _init_catalog_cuts(store, signer, run_loc, reg_loc, prereqs, driver_loc, clock_loc, signed=signed)
    desc, qrows = default_duckdb_rows()
    db_bytes = fake_duckdb_sh_bytes(version=engine_version, describe_rows=desc, query_rows=qrows) if duckdb_bytes is None else duckdb_bytes
    ana = _init_analytics_bundle(store, signer, cat_state, run_loc, reg_loc, db_bytes, engine_version, signed=signed)
    return {
        "store_root": store_root, "store": store, "signer": signer, "run_loc": run_loc,
        "reg_loc": reg_loc, **cat_state, **ana,
    }
