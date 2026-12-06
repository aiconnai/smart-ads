"""Transitive retention reachability closure and one-way logical root-set CAS (ADR-0001 §12.4)."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cache
import hashlib
from types import MappingProxyType
from typing import Any, ClassVar, Final, TypeVar

from smart_ads.analytics import (
    AnalysisExecution, AnalysisPolicy, AnalysisReplayInputBundle, AnalysisResult, AnalysisResultSchema, AnalyticalCertificationRecord, DuckDbBinaryObjectLocator, DuckDbExtensionBinaryLocator, Finding, FormulaBundle, RegressionFixtureV1, ReportExecution,
)
from smart_ads.application.curation_pipeline import _load_p1, _reparse_exact, _require_parquet_codec, _require_store_and_bool
from smart_ads.contracts import (
    ADR_P1_DOMAIN_PREFIXES, AdmittedCollection, ArtifactLocator, BaseMetricDefinition, ClosedValidationError, CollectionResult, GitArtifactProvenance, P1Integrity, canonicalize_jcs, jcs_sha256, loads_strict_json, p1_content_digest, parse_timestamp_utc_micros, require_exact_keys, require_mapping, validate_envelope_timestamp_utc, validate_opaque_ref, validate_sha256_prefixed,
)
from smart_ads.contracts.jcs import _KEY_REGISTRY_SCHEMA, decode_strict_base64
from smart_ads.contracts.scalars import validate_ed25519_key_id
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, ConsumerFeatureFlagContract, IbviAdsDelegationContext, IbviAdsDelegationContract
from smart_ads.contracts.effects import (
    EFFECT_ACTION_MATRIX, AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt, ReservationStatus, RetentionReleaseTarget, RetentionRootAdmissionTarget, _require_json_list, _require_locator_digest_pair, _sorted_locator_tuple, _sorted_object_ref_tuple, _split_p1_envelope, _strict_id, _strict_str, _typed_locator, _validate_nonce, sort_artifact_locators, sort_cell_object_refs, verify_four_record_effect_proof,
)
from smart_ads.contracts.negative_security import NegativeSecurityTestReport
from smart_ads.contracts.operational_evidence import OperationalReadEvidence, SanitizedCandidateFactSet
from smart_ads.contracts.retention import (
    RetentionReleaseProof, RetentionReleaseResult, RetentionRoot, RetentionRootAdmissionProof, RetentionRootAdmissionResult, RetentionRootSetCasReceipt, RetentionRootSetCasRequestProjection, RetentionRootSetHead, compute_object_ref_set_digest, compute_root_locator_set_digest,
)
from smart_ads.contracts.seam import LegacySeamContract, LegacySeamRelease, SeamParityRecord, WheelObjectLocator
from smart_ads.domain import (
    CapabilityInvalidationTransition, CapabilityRevalidationTransition, CurationExecution, DatasetCatalog, DatasetCatalogCutReceipt, DatasetCatalogGenesisConsumptionRecord, DatasetCatalogGenesisRecord, DatasetSnapshot, ExpectedResourceInventory, GenerationManifest, ParquetObjectLocator, PipeboardPhase1Contract, PrivateRegistrySnapshot,
)
from smart_ads.ports.cell_runtime import ClockAttestation
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort

_T = TypeVar("_T")
_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_GRAPH_PROJECTION_SCHEMA: Final[str] = "smart_ads/retention_reachability_graph_projection/v1"
_MAX_SCAN_DEPTH: Final[int] = 128
_S16_SCHEMAS: Final[frozenset[str]] = frozenset(f"smart_ads/{n}/v1" for n in ("stabilization_hour_bucket", "stabilization_period_completion_record", "incident_rollback_result", "incident_rollback_receipt"))
_OTHER_ADR_EFFECT_SPECS: Final[Mapping[str, tuple[str, str, str]]] = MappingProxyType({
    "workload_identity_provision": ("workload_identity_target", "smart_ads/workload_identity_execution_result/v1", "workload_identity_effect_proof"),
    "deployment_config_apply": ("deployment_target", "smart_ads/deployment_config_execution_result/v1", "deployment_config_effect_proof"),
    "shadow_mode_enable": ("shadow_target", "smart_ads/shadow_mode_activation_result/v1", "shadow_mode_effect_proof"),
    "rollback_toggle": ("rollback_target", "smart_ads/rollback_toggle_result/v1", "rollback_test_effect_proof"),
    "incident_rollback": ("incident_rollback_target", "smart_ads/incident_rollback_result/v1", "incident_rollback_effect_proof"),
    "readiness_attestation_sign": ("readiness_attestation_target", "smart_ads/readiness_attestation/v1", "readiness_attestation_effect_proof"),
    "cutover_execution": ("cutover_target", "smart_ads/cutover_execution_result/v1", "cutover_effect_proof"),
    "legacy_read_retirement": ("retirement_target", "smart_ads/retirement_execution_result/v1", "retirement_effect_proof"),
})


_BINARY_LOCATOR_SCHEMAS: Final[frozenset[str]] = frozenset({
    ParquetObjectLocator.SCHEMA, DuckDbBinaryObjectLocator.SCHEMA, DuckDbExtensionBinaryLocator.SCHEMA, WheelObjectLocator.SCHEMA,
})


@dataclass(frozen=True, slots=True)
class ReachabilityClosure:
    """Deterministic transitive reachability closure over `CellObjectStorePort`."""

    root_locators: tuple[ArtifactLocator, ...]
    reachable_object_refs: tuple[str, ...]
    reachable_artifact_locators: tuple[ArtifactLocator, ...]
    reachability_graph_digest: str

    def __post_init__(self) -> None:
        roots = _sorted_locator_tuple(self.root_locators, field_name="reachability_closure.root_locators", allow_empty=True)
        refs = _sorted_object_ref_tuple(self.reachable_object_refs, field_name="reachability_closure.reachable_object_refs", allow_empty=True)
        arts = _sorted_locator_tuple(self.reachable_artifact_locators, field_name="reachability_closure.reachable_artifact_locators", allow_empty=True)
        validate_sha256_prefixed(_strict_str(self.reachability_graph_digest, field_name="reachability_closure.reachability_graph_digest"), field_name="reachability_closure.reachability_graph_digest")
        if not set(roots).issubset(arts) or not {a.object_ref for a in arts}.issubset(refs):
            raise ClosedValidationError("reachability_closure: root/artifact subset invariant violated")
        object.__setattr__(self, "root_locators", roots)
        object.__setattr__(self, "reachable_object_refs", refs)
        object.__setattr__(self, "reachable_artifact_locators", arts)
def _check_store_and_codec(store: object, parquet_codec: object, require_signed: object = False) -> CellObjectStorePort:
    checked_store = _require_store_and_bool(store, require_signed)
    if parquet_codec is not None: _require_parquet_codec(parquet_codec)
    return checked_store

def _dedup_sorted_locators(locators: Iterable[ArtifactLocator], *, field_name: str) -> tuple[ArtifactLocator, ...]:
    by_key = {canonicalize_jcs(_typed_locator(loc, field_name=f"{field_name}[{i}]").to_dict()): _typed_locator(loc, field_name=f"{field_name}[{i}]") for i, loc in enumerate(locators)}
    return tuple(by_key[k] for k in sorted(by_key))

def _validate_optional_integrity(value: object, *, label: str, require_signed: bool = False) -> P1Integrity | None:
    if value is None:
        if require_signed:
            raise ClosedValidationError(f"{label}: signed P1Integrity is required")
        return None
    if type(value) is not P1Integrity:
        raise ClosedValidationError(f"{label}: expected P1Integrity, got {type(value).__name__}")
    fresh = P1Integrity.from_dict(value.to_dict(), require_signed=require_signed or value.is_signed)
    if value != fresh:
        raise ClosedValidationError(f"{label}: malformed P1Integrity")
    return fresh

_OTHER_ADR_STANDALONE_SCHEMAS: Final[frozenset[str]] = frozenset(
    f"smart_ads/{n}/v1"
    for n in (
        "artifact_contract_inventory current_key_state current_key_state_head decomposition_manifest "
        "decomposition_manifest_head delivery_mode_decision_receipt gate2_approval_receipt "
        "gate2_authority_policy gov1_convergence_record "
        "key_authorization_registry key_state_anti_rollback_checkpoint "
        "legacy_deployment_readback legacy_deployment_state_snapshot legacy_read_endpoint_inventory "
        "legacy_step2_implementation_evidence legacy_surface_enumeration_contract "
        "live_certification_certificate live_certification_head live_certification_transition "
        "mcp_rejection_matrix_report migration_completion_record migration_run_context "
        "protected_merge_evidence retirement_execution_result retirement_hour_bucket "
        "retirement_verification_record sealed_sandbox_profile "
        "wheel_boundary_report wheel_build_provenance"
    ).split()
)


def _validate_non_pr4_effect_fields(m: Mapping[str, Any], cls: type[Any], *, subj_kind: str, result_type: str, exp_slot: str) -> None:
    if _strict_str(m["dag_slot"], field_name="dag_slot") != exp_slot:
        raise ClosedValidationError(f"{cls.SCHEMA}.dag_slot: expected {exp_slot!r}")
    run_loc = ArtifactLocator.from_dict(m["migration_run_context_locator"], expected_type=_RUN_CONTEXT_SCHEMA)
    for lk, exp_t in cls._LOCATOR_FIELDS.items():
        ArtifactLocator.from_dict(m[lk], expected_type=result_type if lk == "action_result_locator" else exp_t)
    for id_k in ("authorization_id", "reservation_id", "execution_id", "consumption_id", "effect_proof_id", "linearization_id"):
        if id_k in m:
            _strict_id(m[id_k], field_name=id_k)
    if "parameters_digest" in m:
        validate_sha256_prefixed(_strict_str(m["parameters_digest"], field_name="parameters_digest"), field_name="parameters_digest")
    if "approving_principal_ref" in m:
        validate_opaque_ref(_strict_str(m["approving_principal_ref"], field_name="approving_principal_ref"), field_name="approving_principal_ref", expected_prefix="principal")
    if "predecessor_locators" in m:
        preds = tuple(ArtifactLocator.from_dict(p) for p in _require_json_list(m, "predecessor_locators", label=cls.SCHEMA))
        _sorted_locator_tuple(preds, field_name="predecessor_locators", allow_empty=True)
    if "authorization_receipt_digest" in m:
        _require_locator_digest_pair(ArtifactLocator.from_dict(m["authorization_locator"], expected_type=AuthorizationReceipt.SCHEMA), m["authorization_receipt_digest"], expected_type=AuthorizationReceipt.SCHEMA, loc_field="authorization_locator", digest_field="authorization_receipt_digest")
    if "subject" in m:
        subj = require_mapping(m["subject"], label=f"{cls.SCHEMA}.subject")
        if subj.get("subject_kind") != subj_kind or ArtifactLocator.from_dict(subj.get("migration_run_context_locator"), expected_type=_RUN_CONTEXT_SCHEMA) != run_loc:
            raise ClosedValidationError(f"{cls.SCHEMA}.subject: invalid subject_kind or run context")
        canonicalize_jcs(subj)
    if "single_use_nonce" in m:
        _validate_nonce(m["single_use_nonce"], field_name="single_use_nonce")
    if ("reservation_status" in m and (_strict_str(m["reservation_status"], field_name="reservation_status") not in {"reserved", "consumed"} or m["in_doubt_reason"] is not None)) or ("execution_status" in m and _strict_str(m["execution_status"], field_name="execution_status") != "succeeded") or ("consumption_status" in m and _strict_str(m["consumption_status"], field_name="consumption_status") != "consumed"):
        raise ClosedValidationError(f"{cls.SCHEMA}: non-terminal or in_doubt effect status is forbidden")


def _validate_non_pr4_effect_envelope(raw_doc: Mapping[str, Any], cls: type[Any], *, require_signed: bool) -> Any:
    action = raw_doc.get("action")
    if type(action) is not str or action in EFFECT_ACTION_MATRIX or action not in _OTHER_ADR_EFFECT_SPECS:
        return cls.from_dict(raw_doc, require_signed=require_signed)
    subj_kind, result_type, exp_slot = _OTHER_ADR_EFFECT_SPECS[action]
    m, integ = _split_p1_envelope(raw_doc, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls.SCHEMA, require_signed=require_signed)
    if integ is not None and integ.is_signed and integ.content_digest != p1_content_digest(raw_doc):
        raise ClosedValidationError(f"{cls.SCHEMA}.integrity.content_digest: mismatch")
    _validate_non_pr4_effect_fields(m, cls, subj_kind=subj_kind, result_type=result_type, exp_slot=exp_slot)
    for ts_k in ("issued_at_utc", "valid_until_utc", "reserved_at_utc", "executed_at_utc", "consumed_at_utc", "verified_at_utc"):
        if ts_k in m:
            validate_envelope_timestamp_utc(m[ts_k], field_name=ts_k)
    if "issued_at_utc" in m and _utc_micros(m["issued_at_utc"]) >= _utc_micros(m["valid_until_utc"]):
        raise ClosedValidationError(f"{cls.SCHEMA}: issued_at_utc must precede valid_until_utc")
    return dict(raw_doc)

def _verify_visited_effect_proof(loc: ArtifactLocator, parsed: Any, *, store: CellObjectStorePort, require_signed: bool) -> None:
    if isinstance(parsed, EffectProof):
        auth = _load_p1(store, parsed.authorization_locator, AuthorizationReceipt, field_name="effect_proof.authorization_locator", require_signed=require_signed)
        resv = _load_p1(store, parsed.reservation_locator, AuthorizationReservationRecord, field_name="effect_proof.reservation_locator", require_signed=require_signed)
        ex = _load_p1(store, parsed.execution_locator, ExecutionReceipt, field_name="effect_proof.execution_locator", require_signed=require_signed)
        cn = _load_p1(store, parsed.consumption_locator, AuthorizationConsumptionRecord, field_name="effect_proof.consumption_locator", require_signed=require_signed)
        verify_four_record_effect_proof(effect_proof=parsed, authorization=auth, reservation=resv, execution=ex, consumption=cn, expected_action=parsed.action, expected_dag_slot=parsed.dag_slot, expected_result_type=parsed.action_result_locator.artifact_type, require_signed=require_signed)
        return
    m = require_mapping(parsed, label="effect_proof")
    _, res_t, exp_slot = _OTHER_ADR_EFFECT_SPECS[m["action"]]
    a_loc, r_loc = ArtifactLocator.from_dict(m["authorization_locator"], expected_type=AuthorizationReceipt.SCHEMA), ArtifactLocator.from_dict(m["reservation_locator"], expected_type=AuthorizationReservationRecord.SCHEMA)
    e_loc, c_loc = ArtifactLocator.from_dict(m["execution_locator"], expected_type=ExecutionReceipt.SCHEMA), ArtifactLocator.from_dict(m["consumption_locator"], expected_type=AuthorizationConsumptionRecord.SCHEMA)
    res_loc = ArtifactLocator.from_dict(m["action_result_locator"], expected_type=res_t)
    recs = [(_validate_non_pr4_effect_envelope(raw, sc, require_signed=require_signed), raw, sl, sc) for sl, sc in ((a_loc, AuthorizationReceipt), (r_loc, AuthorizationReservationRecord), (e_loc, ExecutionReceipt), (c_loc, AuthorizationConsumptionRecord)) for raw in (store.get_json_artifact(sl),)]
    if any(not isinstance(rec, Mapping) or ArtifactLocator.for_canonical_bytes(sc.SCHEMA, canonicalize_jcs(raw)) != sl for rec, raw, sl, sc in recs): raise ClosedValidationError(f"effect_proof[{loc.object_ref!r}]: cross-family or digest-mismatched linked record")
    ad, rd, ed, cd = (pair[0] for pair in recs)
    subj_jcs = canonicalize_jcs(ad["subject"])
    times = (_utc_micros(ad["issued_at_utc"]), _utc_micros(rd["reserved_at_utc"]), _utc_micros(ed["executed_at_utc"]), _utc_micros(cd["consumed_at_utc"]), _utc_micros(m["verified_at_utc"]))
    reg_locs = {P1Integrity.from_dict(d["integrity"]).key_registry_snapshot_locator for d in (ad, rd, ed, cd, m) if "integrity" in d}
    if (
        len(reg_locs) > 1 or any((d["action"], d["dag_slot"], ArtifactLocator.from_dict(d["migration_run_context_locator"])) != (m["action"], exp_slot, ArtifactLocator.from_dict(m["migration_run_context_locator"])) for d in (ad, rd, ed, cd))
        or len({ad["single_use_nonce"], rd["single_use_nonce"], ed["single_use_nonce"], cd["single_use_nonce"]}) != 1
        or (ArtifactLocator.from_dict(rd["authorization_locator"]), rd["authorization_receipt_digest"]) != (a_loc, a_loc.content_digest)
        or (ArtifactLocator.from_dict(ed["authorization_locator"]), ArtifactLocator.from_dict(ed["reservation_locator"]), ArtifactLocator.from_dict(ed["action_result_locator"])) != (a_loc, r_loc, res_loc)
        or (ArtifactLocator.from_dict(cd["authorization_locator"]), cd["authorization_receipt_digest"], ArtifactLocator.from_dict(cd["reservation_locator"]), ArtifactLocator.from_dict(cd["execution_locator"])) != (a_loc, a_loc.content_digest, r_loc, e_loc)
        or canonicalize_jcs(rd["subject"]) != subj_jcs or canonicalize_jcs(ed["subject"]) != subj_jcs
        or not all(times[i] <= times[i + 1] for i in range(4)) or times[2] >= _utc_micros(ad["valid_until_utc"])
    ): raise ClosedValidationError(f"effect_proof[{loc.object_ref!r}]: non-PR4 four-record chain or chronology mismatch")
    if m["action"] == "incident_rollback":
        from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
        from smart_ads.contracts.incident_rollback import IncidentRollbackResult, validate_incident_rollback_target_subject
        inc_res = _load_p1(store, res_loc, IncidentRollbackResult, field_name="effect_proof.action_result_locator", require_signed=require_signed)
        if validate_incident_rollback_target_subject(ad["subject"], inc_res).migration_run_context_locator != ArtifactLocator.from_dict(m["migration_run_context_locator"]): raise ClosedValidationError(f"effect_proof[{loc.object_ref!r}]: incident_rollback subject migration_run_context_locator mismatch")
        res_clk = _load_p1(store, inc_res.clock_attestation_locator, ClockAttestation, field_name="effect_proof.result.clock_attestation_locator", require_signed=require_signed)
        c_lo, c_up = res_clk.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)
        if not (c_lo <= _utc_micros(inc_res.completed_at_utc) <= c_up) or c_up >= times[2]: raise ClosedValidationError(f"effect_proof[{loc.object_ref!r}]: incident_rollback_result completed_at_utc outside clock interval or >= executed_at_utc")


def _s12_to_s16_p1_classes() -> tuple[type[Any], ...]:
    from smart_ads.contracts import (
        AcceptanceProfile, BusinessCalendar, CutoverExecutionResult, DailyAcceptanceToken,
        DecompositionForkAdjudication, DeploymentConfigExecutionResult, FeatureFlagAckRecord,
        FeatureFlagReadbackRecord, Gate3EvidencePacket, Gate3FreshnessProfile, Gate3SelectionReceipt,
        Gate4FreshnessProfile, Gate4VerificationRecord, IncidentRollbackReceipt, IncidentRollbackResult,
        ManifestValidationRecord, MigrationManifest, OperationalReadProofSet, ReadinessAttestation,
        ReadinessAttestationPayload, ReservationReconciliationRecord, RollbackDrainRecord,
        RollbackPrestateRecord, RollbackQueryLog, RollbackTestProtocol, RollbackTestReceipt,
        RollbackToggleEvent, RollbackToggleResult, ShadowAcceptanceRecord, ShadowModeActivationResult,
        SmartAdsLiveReadActivationReceipt, StabilizationHourBucket, StabilizationPeriodCompletionRecord,
        WeeklyAcceptanceToken, WorkloadIdentityExecutionResult,
    )
    return (
        Gate3FreshnessProfile, Gate3EvidencePacket, Gate3SelectionReceipt, SmartAdsLiveReadActivationReceipt,
        ReservationReconciliationRecord, DecompositionForkAdjudication, BusinessCalendar, AcceptanceProfile,
        DailyAcceptanceToken, WeeklyAcceptanceToken, ShadowModeActivationResult, OperationalReadProofSet,
        ShadowAcceptanceRecord, RollbackPrestateRecord, RollbackTestProtocol, RollbackToggleEvent,
        FeatureFlagAckRecord, RollbackDrainRecord, FeatureFlagReadbackRecord, RollbackQueryLog,
        RollbackToggleResult, RollbackTestReceipt, WorkloadIdentityExecutionResult, DeploymentConfigExecutionResult,
        MigrationManifest, ManifestValidationRecord, ReadinessAttestationPayload, ReadinessAttestation,
        Gate4FreshnessProfile, Gate4VerificationRecord, CutoverExecutionResult, StabilizationHourBucket,
        StabilizationPeriodCompletionRecord, IncidentRollbackResult, IncidentRollbackReceipt,
    )


def _verify_incident_checkpoint_retained_proofs(store: CellObjectStorePort, cp_obs: tuple[ArtifactLocator, ...], *, label: str) -> None:
    covered: set[bytes] = set()
    for loc in cp_obs:
        if loc.artifact_type == EffectProof.SCHEMA:
            doc = store.get_json_artifact(loc)
            if doc.get("action") != "incident_rollback": raise ClosedValidationError(f"{label}: observed EffectProof must have action 'incident_rollback'")
            covered.add(canonicalize_jcs(ArtifactLocator.from_dict(doc.get("action_result_locator"), expected_type="smart_ads/incident_rollback_result/v1").to_dict()))
        elif loc.artifact_type == "smart_ads/incident_rollback_receipt/v1":
            rdoc = store.get_json_artifact(loc)
            res_loc = ArtifactLocator.from_dict(rdoc.get("incident_rollback_result_locator"), expected_type="smart_ads/incident_rollback_result/v1")
            ep_doc = store.get_json_artifact(ArtifactLocator.from_dict(rdoc.get("incident_rollback_effect_proof_locator"), expected_type=EffectProof.SCHEMA))
            if ep_doc.get("action") != "incident_rollback" or ArtifactLocator.from_dict(ep_doc.get("action_result_locator"), expected_type="smart_ads/incident_rollback_result/v1") != res_loc:
                raise ClosedValidationError(f"{label}: IncidentRollbackReceipt effect proof mismatch")
            covered.add(canonicalize_jcs(res_loc.to_dict()))
    for loc in cp_obs:
        if loc.artifact_type == "smart_ads/incident_rollback_result/v1" and canonicalize_jcs(loc.to_dict()) not in covered:
            raise ClosedValidationError(f"{label}: IncidentRollbackResult requires its retained EffectProof or IncidentRollbackReceipt locator")

@cache
def _schema_parsers() -> Mapping[str, Callable[[Mapping[str, Any], bool], Any]]:
    from smart_ads.reconciliation import Certification7ARecord, Certification7BRecord, NativeRequestProjection, ToleranceProfile
    p1_classes: tuple[type[Any], ...] = (
        AdmittedCollection, CollectionResult, BaseMetricDefinition, GitArtifactProvenance, NegativeSecurityTestReport,
        OperationalReadEvidence, SanitizedCandidateFactSet, RetentionRoot, RetentionRootSetHead,
        RetentionRootSetCasReceipt, RetentionRootAdmissionResult, RetentionRootAdmissionProof,
        RetentionReleaseResult, RetentionReleaseProof, PrivateRegistrySnapshot, ExpectedResourceInventory,
        PipeboardPhase1Contract, CapabilityRevalidationTransition, CapabilityInvalidationTransition,
        CurationExecution, GenerationManifest, DatasetCatalogGenesisRecord, DatasetCatalogGenesisConsumptionRecord,
        DatasetCatalog, DatasetCatalogCutReceipt, DatasetSnapshot, ClockAttestation, FormulaBundle, AnalysisPolicy,
        AnalysisResultSchema, AnalysisResult, AnalysisExecution, Finding, AnalyticalCertificationRecord,
        AnalysisReplayInputBundle, ReportExecution, ToleranceProfile, NativeRequestProjection,
        Certification7BRecord, Certification7ARecord, LegacySeamContract, LegacySeamRelease,
        SeamParityRecord, IbviAdsDelegationContext, IbviAdsDelegationContract,
        ConsumerFeatureFlagContract, ConsumerDeploymentReadback, *_s12_to_s16_p1_classes(),
    )
    effects = (AuthorizationReceipt, AuthorizationReservationRecord, ExecutionReceipt, AuthorizationConsumptionRecord, EffectProof)
    out: dict[str, Callable[[Mapping[str, Any], bool], Any]] = {c.SCHEMA: (lambda d, req, _c=c: _c.from_dict(d, require_signed=req)) for c in p1_classes}
    out[RegressionFixtureV1.SCHEMA] = lambda d, _req: RegressionFixtureV1.from_dict(d)
    out.update({sch: (lambda d, _req: canonicalize_jcs(d)) for sch in _OTHER_ADR_STANDALONE_SCHEMAS})
    out.update({c.SCHEMA: (lambda d, req, _c=c: _validate_non_pr4_effect_envelope(d, _c, require_signed=req)) for c in effects})
    return MappingProxyType(out)

def _validate_resolved_integrity(loc: ArtifactLocator, mapping: Mapping[str, Any], *, require_signed: bool) -> None:
    label = f"resolved_artifact[{loc.object_ref!r}].integrity"
    raw = mapping["integrity"]
    if loc.artifact_type == _KEY_REGISTRY_SCHEMA and isinstance(raw, Mapping) and raw.get("key_registry_snapshot_locator") is None:
        exp_keys = {"key_id", "key_registry_snapshot_locator", "content_digest", "signature_base64"} if (require_signed or "signature_base64" in raw) else {"key_id", "key_registry_snapshot_locator"}
        integ_m = require_exact_keys(raw, exp_keys, label=label)
        validate_ed25519_key_id(integ_m["key_id"], field_name=f"{label}.key_id")
        if "signature_base64" in integ_m:
            if validate_sha256_prefixed(integ_m["content_digest"], field_name=f"{label}.content_digest") != p1_content_digest(mapping):
                raise ClosedValidationError(f"{label}.content_digest: P1 content_digest mismatch")
            decode_strict_base64(integ_m["signature_base64"], field_name=f"{label}.signature_base64", expected_len=64)
        return
    integ = P1Integrity.from_dict(raw, require_signed=require_signed)
    if integ.is_signed and integ.content_digest != p1_content_digest(mapping):
        raise ClosedValidationError(f"resolved_artifact[{loc.object_ref!r}]: P1 content_digest mismatch")


def _validate_resolved_json_doc(loc: ArtifactLocator, raw_doc: object, *, require_signed: bool) -> Any:
    if loc.artifact_type == ArtifactLocator.SCHEMA or loc.artifact_type in _BINARY_LOCATOR_SCHEMAS:
        raise ClosedValidationError(f"resolved_artifact[{loc.object_ref!r}]: embedded locator schema {loc.artifact_type!r} forbidden as standalone artifact")
    mapping = require_mapping(raw_doc, label=f"resolved_artifact[{loc.object_ref!r}]")
    if mapping.get("$schema") != loc.artifact_type:
        raise ClosedValidationError(f"resolved_artifact[{loc.object_ref!r}]: '$schema' != {loc.artifact_type!r}")
    if (loc.artifact_type in ADR_P1_DOMAIN_PREFIXES and require_signed) or "integrity" in mapping:
        if "integrity" not in mapping:
            raise ClosedValidationError(f"resolved_artifact[{loc.object_ref!r}]: missing P1 integrity")
        _validate_resolved_integrity(loc, mapping, require_signed=require_signed)
    parser = _schema_parsers().get(loc.artifact_type)
    if parser is None:
        raise ClosedValidationError(f"resolved_artifact[{loc.object_ref!r}]: unknown or unprofiled standalone schema {loc.artifact_type!r}")
    return parser(mapping, require_signed)

def _verify_embedded_binary_locator(node: Mapping[str, Any], *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None) -> str:
    schema = node.get("$schema")
    if schema == ParquetObjectLocator.SCHEMA:
        pq = ParquetObjectLocator.from_dict(node)
        raw = store.get_bytes(pq.object_ref, expected_size_bytes=pq.size_bytes)
        if len(raw) != pq.size_bytes or "sha256:" + hashlib.sha256(raw).hexdigest() != pq.physical_parquet_digest:
            raise ClosedValidationError("parquet_object_locator: raw SHA-256 or size mismatch")
        if parquet_codec is not None:
            parquet_codec.decode_and_verify_landing_rows(raw, expected_partition_key=pq.partition_key)
        return pq.object_ref
    if schema == DuckDbBinaryObjectLocator.SCHEMA:
        loc_obj: Any = DuckDbBinaryObjectLocator.from_dict(node)
        exp_sha = loc_obj.binary_sha256
    elif schema == DuckDbExtensionBinaryLocator.SCHEMA:
        loc_obj = DuckDbExtensionBinaryLocator.from_dict(node)
        exp_sha = loc_obj.binary_sha256
    else:
        loc_obj = WheelObjectLocator.from_dict(node)
        exp_sha = loc_obj.wheel_digest
    raw = store.get_bytes(loc_obj.object_ref, expected_size_bytes=loc_obj.size_bytes)
    if len(raw) != loc_obj.size_bytes or "sha256:" + hashlib.sha256(raw).hexdigest() != exp_sha:
        raise ClosedValidationError(f"{schema}: raw binary SHA-256 or size mismatch")
    return str(loc_obj.object_ref)

def _scan_json_tree_references(
    node: Any, *, is_root: bool, depth: int, store: CellObjectStorePort,
    parquet_codec: ParquetLandingCodecPort | None, child_locs: list[ArtifactLocator], binary_refs: list[str],
) -> None:
    if depth > _MAX_SCAN_DEPTH:
        raise ClosedValidationError("retention_reachability_graph: maximum JSON nesting depth exceeded")
    if isinstance(node, Mapping):
        if not is_root:
            schema = node.get("$schema")
            if schema == ArtifactLocator.SCHEMA:
                child_locs.append(ArtifactLocator.from_dict(node))
                return
            if type(schema) is str and schema in _BINARY_LOCATOR_SCHEMAS:
                binary_refs.append(_verify_embedded_binary_locator(node, store=store, parquet_codec=parquet_codec))
                return
        for val in node.values():
            _scan_json_tree_references(val, is_root=False, depth=depth + 1, store=store, parquet_codec=parquet_codec, child_locs=child_locs, binary_refs=binary_refs)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _scan_json_tree_references(item, is_root=False, depth=depth + 1, store=store, parquet_codec=parquet_codec, child_locs=child_locs, binary_refs=binary_refs)

def _root_seed_locators(target_loc: ArtifactLocator, run_loc: ArtifactLocator, integrity: P1Integrity | None) -> tuple[ArtifactLocator, ...]:
    return _dedup_sorted_locators([target_loc, run_loc, *(() if integrity is None else (integrity.key_registry_snapshot_locator,))], field_name="retention_root.seeds")

def _verify_blob_bytes(store: CellObjectStorePort, ref: str, exp_sha: str | None = None) -> None:
    raw, dig = store.get_bytes(ref), ref.removeprefix("cell-object:")
    if (exp_sha is not None and dig != exp_sha) or len(raw) < 1 or "sha256:" + hashlib.sha256(raw).hexdigest() != dig:
        raise ClosedValidationError(f"retention_reachability_graph: missing, empty, or SHA-256-mismatched blob {ref!r}")

def _verify_visited_retention_root(
    root: RetentionRoot, outer_loc: ArtifactLocator, visited: Mapping[bytes, ArtifactLocator],
    adjacency: Mapping[bytes, tuple[tuple[ArtifactLocator, ...], tuple[str, ...]]], cond_adj: Mapping[bytes, tuple[str, ...]], store: CellObjectStorePort,
    *, hist_keys: set[bytes] | None = None, pinned_cond_refs: set[str] | None = None,
) -> None:
    stack = list(_root_seed_locators(root.target_artifact_locator, root.migration_run_context_locator, root.integrity))
    seen_keys: set[bytes] = set()
    base_refs: set[str] = set()
    cond_refs: set[str] = set()
    while stack:
        cur = stack.pop()
        ck = canonicalize_jcs(cur.to_dict())
        if ck not in seen_keys:
            seen_keys.add(ck)
            children, bins = adjacency[ck]
            base_refs.update((cur.object_ref, *bins))
            cond_refs.update(cond_adj.get(ck, ()))
            stack.extend(children)
    if outer_loc.object_ref in (base_refs | cond_refs): raise ClosedValidationError("retention_root: outer self-referential cycle detected")
    legacy_eligible = not any(visited[ck].artifact_type in _S16_SCHEMAS for ck in seen_keys)
    base_ord = sort_cell_object_refs(base_refs, allow_empty=False, field_name="retention_root.pinned_object_refs")
    exp_ord = sort_cell_object_refs(base_refs | cond_refs, allow_empty=False, field_name="retention_root.pinned_object_refs")
    hist_ok = legacy_eligible and root.pinned_object_refs == base_ord and root.pinned_object_set_digest == compute_object_ref_set_digest(base_ord, allow_empty=False)
    curr_ok = root.pinned_object_refs == exp_ord and root.pinned_object_set_digest == compute_object_ref_set_digest(exp_ord, allow_empty=False)
    if not hist_ok and not curr_ok: raise ClosedValidationError("retention_root: pinned_object_refs or digest mismatch against transitive closure")
    if hist_ok and hist_keys is not None: hist_keys.update(seen_keys)
    if curr_ok and not hist_ok:
        if pinned_cond_refs is not None: pinned_cond_refs.update(cond_refs)
        for cref in cond_refs - base_refs: _verify_blob_bytes(store, cref)

def _check_cond_blob(ref: str, exp_sha: str, *, store: CellObjectStorePort, cond_bins: list[str], mode: str, flt: frozenset[str] | None) -> None:
    cond_bins.append(ref)
    if mode == "require" or (mode == "matching" and flt is not None and ref in flt): _verify_blob_bytes(store, ref, exp_sha)

def _verify_bare_binary_refs(
    parsed: Any, *, store: CellObjectStorePort, raw_bins: list[str], cond_bins: list[str],
    conductor_blob_mode: str = "require", pinned_cond_filter: frozenset[str] | None = None,
) -> None:
    if isinstance(parsed, LegacySeamRelease):
        pairs: tuple[tuple[str, str | None], ...] = ((parsed.baseline_commit_object_ref, None), *((e.child_commit_object_ref, None) for e in parsed.parent_edge_chain))
        _check_cond_blob(f"cell-object:{parsed.seam_git_artifact.file_content_sha256}", parsed.seam_git_artifact.file_content_sha256, store=store, cond_bins=cond_bins, mode=conductor_blob_mode, flt=pinned_cond_filter)
    elif isinstance(parsed, ConsumerDeploymentReadback):
        pairs = ((parsed.live_adapter_object_ref, parsed.live_adapter_artifact.file_content_sha256), (parsed.live_feature_flag_object_ref, parsed.live_feature_flag_artifact.file_content_sha256))
    elif isinstance(parsed, IbviAdsDelegationContract):
        prov = GitArtifactProvenance.from_dict(store.get_json_artifact(parsed.host_conductor_git_provenance_locator), require_signed=False)
        _check_cond_blob(f"cell-object:{prov.file_content_sha256}", prov.file_content_sha256, store=store, cond_bins=cond_bins, mode=conductor_blob_mode, flt=pinned_cond_filter)
        return
    else: return
    for ref, exp_sha in pairs:
        _verify_blob_bytes(store, ref, exp_sha)
        raw_bins.append(ref)

def _visit_locator(
    loc: ArtifactLocator, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None, require_signed: bool,
    visiting: set[bytes], visiting_refs: set[str], visited: dict[bytes, ArtifactLocator],
    adjacency: dict[bytes, tuple[tuple[ArtifactLocator, ...], tuple[str, ...]]], cond_adj: dict[bytes, tuple[str, ...]],
    all_object_refs: set[str], conductor_blob_mode: str = "require", pinned_cond_filter: frozenset[str] | None = None,
    hist_keys: set[bytes] | None = None, pinned_cond_refs: set[str] | None = None,
) -> None:
    loc_key = canonicalize_jcs(loc.to_dict())
    if loc_key in visiting or loc.object_ref in visiting_refs:
        raise ClosedValidationError(f"retention_reachability_graph: locator cycle detected at {loc.object_ref!r}")
    if loc_key in visited: return
    visiting.add(loc_key)
    visiting_refs.add(loc.object_ref)
    raw_doc = store.get_json_artifact(loc)
    parsed = _validate_resolved_json_doc(loc, raw_doc, require_signed=require_signed)
    raw_children, raw_bins, cond_bins = [], [], []
    _scan_json_tree_references(raw_doc, is_root=True, depth=0, store=store, parquet_codec=parquet_codec, child_locs=raw_children, binary_refs=raw_bins)
    _verify_bare_binary_refs(parsed, store=store, raw_bins=raw_bins, cond_bins=cond_bins, conductor_blob_mode=conductor_blob_mode, pinned_cond_filter=pinned_cond_filter)
    sorted_children = _dedup_sorted_locators(raw_children, field_name="child_locators")
    sorted_bins, sorted_conds = sort_cell_object_refs(set(raw_bins), allow_empty=True, field_name="binary_refs"), sort_cell_object_refs(set(cond_bins), allow_empty=True, field_name="conductor_refs")
    for child_loc in sorted_children:
        _visit_locator(child_loc, store=store, parquet_codec=parquet_codec, require_signed=require_signed, visiting=visiting, visiting_refs=visiting_refs, visited=visited, adjacency=adjacency, cond_adj=cond_adj, all_object_refs=all_object_refs, conductor_blob_mode=conductor_blob_mode, pinned_cond_filter=pinned_cond_filter, hist_keys=hist_keys, pinned_cond_refs=pinned_cond_refs)
    if ArtifactLocator.for_canonical_bytes(loc.artifact_type, canonicalize_jcs(raw_doc)) != loc:
        raise ClosedValidationError(f"retention_reachability_graph: resolved JSON digest mismatch on {loc.object_ref!r}")
    visiting.remove(loc_key)
    visiting_refs.remove(loc.object_ref)
    if loc.artifact_type == EffectProof.SCHEMA: _verify_visited_effect_proof(loc, parsed, store=store, require_signed=require_signed)
    elif isinstance(parsed, RetentionRoot): _verify_visited_retention_root(parsed, loc, visited, adjacency, cond_adj, store, hist_keys=hist_keys, pinned_cond_refs=pinned_cond_refs)
    elif isinstance(parsed, RetentionRootSetHead) and parsed.predecessor_head_locator is not None:
        pred = _load_p1(store, parsed.predecessor_head_locator, RetentionRootSetHead, field_name="head.predecessor_head_locator", require_signed=require_signed)
        if (pred.cell_ref, pred.head_epoch) != (parsed.cell_ref, parsed.head_epoch - 1): raise ClosedValidationError("retention_root_set_head: predecessor_head_locator cell_ref or head_epoch mismatch")
    visited[loc_key], adjacency[loc_key], cond_adj[loc_key] = loc, (sorted_children, sorted_bins), sorted_conds
    active_conds = sorted_conds if conductor_blob_mode == "require" else (tuple(c for c in sorted_conds if pinned_cond_filter is not None and c in pinned_cond_filter) if conductor_blob_mode == "matching" else ())
    all_object_refs.update((loc.object_ref, *sorted_bins, *active_conds))

def _auto_cond_bins_map(ordered_roots: tuple[ArtifactLocator, ...], ordered_keys: list[bytes], adjacency: Mapping[bytes, tuple[tuple[ArtifactLocator, ...], tuple[str, ...]]], cond_adj: Mapping[bytes, tuple[str, ...]], hist_keys: set[bytes], pinned_cond_refs: set[str], store: CellObjectStorePort) -> dict[bytes, tuple[str, ...]]:
    stack = [canonicalize_jcs(r.to_dict()) for r in ordered_roots if r.artifact_type not in (RetentionRoot.SCHEMA, RetentionRootSetHead.SCHEMA)]
    req_keys: set[bytes] = set()
    while stack:
        ck = stack.pop()
        if ck not in req_keys:
            req_keys.add(ck)
            stack.extend(canonicalize_jcs(c.to_dict()) for c in adjacency[ck][0] if c.artifact_type not in (RetentionRoot.SCHEMA, RetentionRootSetHead.SCHEMA))
    out: dict[bytes, tuple[str, ...]] = {}
    for ck in ordered_keys:
        act = tuple(cref for cref in cond_adj[ck] if ck not in hist_keys or ck in req_keys or cref in pinned_cond_refs)
        for cref in act: _verify_blob_bytes(store, cref)
        out[ck] = act
    return out

def _compute_reachability(
    target_locators: Sequence[ArtifactLocator], *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None, require_signed: bool,
    conductor_blob_mode: str = "require", pinned_cond_filter: frozenset[str] | None = None,
) -> ReachabilityClosure:
    if isinstance(target_locators, (str, bytes)) or not isinstance(target_locators, Sequence): raise ClosedValidationError("target_locators: expected Sequence of ArtifactLocator")
    ordered_roots = _dedup_sorted_locators(target_locators, field_name="target_locators")
    visiting, visiting_refs, visited, adjacency, cond_adj, all_refs, hist_keys, pinned_cond_refs = set(), set(), {}, {}, {}, set(), set(), set()
    for root_loc in ordered_roots:
        _visit_locator(root_loc, store=store, parquet_codec=parquet_codec, require_signed=require_signed, visiting=visiting, visiting_refs=visiting_refs, visited=visited, adjacency=adjacency, cond_adj=cond_adj, all_object_refs=all_refs, conductor_blob_mode=conductor_blob_mode, pinned_cond_filter=pinned_cond_filter, hist_keys=hist_keys, pinned_cond_refs=pinned_cond_refs)
    ordered_keys = sorted(visited)
    auto_conds = _auto_cond_bins_map(ordered_roots, ordered_keys, adjacency, cond_adj, hist_keys, pinned_cond_refs, store) if conductor_blob_mode == "auto" else None
    if auto_conds is not None: all_refs.update(c for cs in auto_conds.values() for c in cs)
    ordered_arts, ordered_refs = tuple(visited[k] for k in ordered_keys), sort_cell_object_refs(all_refs, allow_empty=True, field_name="reachable_object_refs")
    def _bins_for(k: bytes) -> list[str]:
        conds = auto_conds[k] if auto_conds is not None else (cond_adj[k] if conductor_blob_mode == "require" else (tuple(c for c in cond_adj[k] if pinned_cond_filter is not None and c in pinned_cond_filter) if conductor_blob_mode == "matching" else ()))
        return list(sort_cell_object_refs((*adjacency[k][1], *conds), allow_empty=True, field_name="binary_refs"))
    adj_list = [{"artifact_locator": visited[k].to_dict(), "artifact_edges": [c.to_dict() for c in adjacency[k][0]], "binary_object_refs": _bins_for(k)} for k in ordered_keys]
    graph_digest = jcs_sha256({"$schema": _GRAPH_PROJECTION_SCHEMA, "root_locators": [r.to_dict() for r in ordered_roots], "reachable_artifact_locators": [a.to_dict() for a in ordered_arts], "reachable_object_refs": list(ordered_refs), "adjacency": adj_list})
    return ReachabilityClosure(ordered_roots, ordered_refs, ordered_arts, graph_digest)

def compute_retention_reachability_graph(target_locators: Sequence[ArtifactLocator], *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None = None) -> ReachabilityClosure:
    """Compute the verified transitive reachability closure of `target_locators` in `store`."""
    return _compute_reachability(target_locators, store=_check_store_and_codec(store, parquet_codec), parquet_codec=parquet_codec, require_signed=False, conductor_blob_mode="auto")

def build_retention_root(
    *, root_id: str, cell_ref: str, migration_run_context_locator: ArtifactLocator, target_artifact_locator: ArtifactLocator,
    created_at_utc: str, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None = None, integrity: P1Integrity | None = None,
) -> tuple[RetentionRoot, ArtifactLocator]:
    """Verify full transitive closure, exclude outer self-ref, and store `RetentionRoot`."""
    checked_store, checked_int = _check_store_and_codec(store, parquet_codec), _validate_optional_integrity(integrity, label="integrity")
    run_loc = _typed_locator(migration_run_context_locator, field_name="migration_run_context_locator", expected_type=_RUN_CONTEXT_SCHEMA)
    target_loc = _typed_locator(target_artifact_locator, field_name="target_artifact_locator")
    if target_loc.artifact_type == RetentionRoot.SCHEMA or target_loc.artifact_type == ArtifactLocator.SCHEMA or target_loc.artifact_type in _BINARY_LOCATOR_SCHEMAS or target_loc.artifact_type not in _schema_parsers():
        raise ClosedValidationError(f"target_artifact_locator: invalid or unprofiled target schema {target_loc.artifact_type!r}")
    req_signed = bool(checked_int is not None and checked_int.is_signed)
    closure = _compute_reachability(_root_seed_locators(target_loc, run_loc, checked_int), store=checked_store, parquet_codec=parquet_codec, require_signed=req_signed)
    root = RetentionRoot(root_id, cell_ref, run_loc, target_loc, closure.reachable_object_refs, created_at_utc, integrity=checked_int)
    if root.locator().object_ref in root.pinned_object_refs or target_loc.object_ref not in root.pinned_object_refs: raise ClosedValidationError("retention_root: self-referential cycle or missing 0-hop target ref")
    stored_loc = checked_store.put_json_artifact(RetentionRoot.SCHEMA, root.to_dict())
    if stored_loc != root.locator(): raise ClosedValidationError("retention_root: stored locator mismatch")
    _reparse_exact(root, RetentionRoot, label="root", require_signed=req_signed)
    return root, stored_loc

def verify_retention_root(root: RetentionRoot, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None = None, require_signed: bool = False) -> ReachabilityClosure:
    """Verify `RetentionRoot` 0-hop inclusion, outer self-exclusion, and exact closure equality (historical or current)."""
    checked_store = _check_store_and_codec(store, parquet_codec, require_signed)
    fresh = _reparse_exact(root, RetentionRoot, label="root", require_signed=require_signed)
    seeds, pinned_set = _root_seed_locators(fresh.target_artifact_locator, fresh.migration_run_context_locator, fresh.integrity), set(fresh.pinned_object_refs)
    if fresh.locator().object_ref in pinned_set or not {s.object_ref for s in seeds}.issubset(pinned_set): raise ClosedValidationError("retention_root: 0-hop target/seed missing or outer object_ref cycle detected")
    if fresh.target_artifact_locator.artifact_type not in _S16_SCHEMAS:
        base_cl = _compute_reachability(seeds, store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="none")
        if not any(a.artifact_type in _S16_SCHEMAS for a in base_cl.reachable_artifact_locators) and fresh.pinned_object_refs == base_cl.reachable_object_refs and fresh.pinned_object_set_digest == compute_object_ref_set_digest(base_cl.reachable_object_refs, allow_empty=False):
            return base_cl
    closure = _compute_reachability(seeds, store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="require")
    if fresh.pinned_object_refs != closure.reachable_object_refs or fresh.pinned_object_set_digest != compute_object_ref_set_digest(closure.reachable_object_refs, allow_empty=False):
        raise ClosedValidationError("retention_root: pinned_object_refs or digest mismatch against recomputed closure")
    return closure

def _head_pinned_object_refs(head: RetentionRootSetHead, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None, require_signed: bool) -> tuple[frozenset[str], str]:
    fresh_head = _reparse_exact(head, RetentionRootSetHead, label="head", require_signed=require_signed)
    resolved = [_load_p1(store, loc, RetentionRoot, field_name="head.live_root_locators[]", require_signed=require_signed) for loc in fresh_head.live_root_locators]
    if any(r.cell_ref != fresh_head.cell_ref for r in resolved): raise ClosedValidationError("retention_root_set_head: cross-cell RetentionRoot is forbidden")
    expected_union = {loc.object_ref for loc in fresh_head.live_root_locators} | {ref for r in resolved for ref in r.pinned_object_refs}
    closure = _compute_reachability(fresh_head.live_root_locators, store=store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="matching", pinned_cond_filter=frozenset(expected_union))
    if frozenset(closure.reachable_object_refs) != expected_union: raise ClosedValidationError("retention_root_set_head: union of live root pinned_object_refs diverged from graph")
    return frozenset(closure.reachable_object_refs), closure.reachability_graph_digest

def head_pinned_object_refs(head: RetentionRootSetHead, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None = None) -> tuple[frozenset[str], str]:
    """Return `(pinned_object_refs, reachability_graph_digest)` for `head`."""
    return _head_pinned_object_refs(head, store=_check_store_and_codec(store, parquet_codec), parquet_codec=parquet_codec, require_signed=False)

def _validate_integrities_map(
    integrities: Mapping[str, P1Integrity] | None, *, required_keys: frozenset[str], allowed_keys: frozenset[str], require_signed: bool,
) -> dict[str, P1Integrity]:
    if integrities is None:
        if require_signed:
            raise ClosedValidationError("integrities: signed P1Integrity mapping required when require_signed=True")
        return {}
    if not isinstance(integrities, Mapping) or any(type(k) is not str or k not in allowed_keys for k in integrities):
        raise ClosedValidationError("integrities: invalid mapping or unsupported envelope key")
    out = {k: _validate_optional_integrity(v, label=f"integrities[{k!r}]", require_signed=require_signed) for k, v in integrities.items()}
    clean = {k: v for k, v in out.items() if v is not None}
    if require_signed and not required_keys.issubset(clean):
        raise ClosedValidationError(f"integrities: missing required signed keys {sorted(required_keys - set(clean))!r}")
    return clean

def _check_key_registry_consistency(*envelopes: Any) -> None:
    if len({e.integrity.key_registry_snapshot_locator for e in envelopes if getattr(e, "integrity", None) is not None}) > 1: raise ClosedValidationError("retention_service: key_registry_snapshot_locator mismatch across envelopes")

def _utc_micros(ts: str) -> int:
    return parse_timestamp_utc_micros(ts, allow_whole_seconds=True)

def _root_matches_conductor_mode(
    r_obj: RetentionRoot, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None, require_signed: bool, mode: str,
) -> bool:
    seeds, pinned = _root_seed_locators(r_obj.target_artifact_locator, r_obj.migration_run_context_locator, r_obj.integrity), set(r_obj.pinned_object_refs)
    if r_obj.locator().object_ref in pinned or not {s.object_ref for s in seeds}.issubset(pinned): raise ClosedValidationError("retention_root_admission: 0-hop target/seed missing or self-cycle detected")
    cl = _compute_reachability(seeds, store=store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode=mode)
    if mode == "none" and any(a.artifact_type in _S16_SCHEMAS for a in cl.reachable_artifact_locators): return False
    return r_obj.pinned_object_refs == cl.reachable_object_refs and r_obj.pinned_object_set_digest == compute_object_ref_set_digest(cl.reachable_object_refs, allow_empty=False)

def _verify_admission_roots_and_closures(
    *, b_head: RetentionRootSetHead, admitted_locs: tuple[ArtifactLocator, ...], run_loc: ArtifactLocator,
    store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None, require_signed: bool, require_current_closure: bool = True,
) -> tuple[tuple[ArtifactLocator, ...], str, frozenset[str], str, ReachabilityClosure, ReachabilityClosure]:
    if not set(admitted_locs).isdisjoint(b_head.live_root_locators): raise ClosedValidationError("retention_root_admission: admitted_root_locators overlaps live_root_locators")
    adm_resolved = [_load_p1(store, r_loc, RetentionRoot, field_name="admitted_root_locators[]", require_signed=require_signed) for r_loc in admitted_locs]
    if any((r.cell_ref, r.migration_run_context_locator) != (b_head.cell_ref, run_loc) for r in adm_resolved): raise ClosedValidationError("retention_root_admission: admitted root cell_ref or run mismatch")
    b_objs, b_dig = _head_pinned_object_refs(b_head, store=store, parquet_codec=parquet_codec, require_signed=require_signed)
    if require_current_closure:
        if not all(_root_matches_conductor_mode(r, store=store, parquet_codec=parquet_codec, require_signed=require_signed, mode="require") for r in adm_resolved): raise ClosedValidationError("retention_root_admission: admitted roots must pin current reachability closure including conductor blobs")
    elif not all((r.target_artifact_locator.artifact_type not in _S16_SCHEMAS and _root_matches_conductor_mode(r, store=store, parquet_codec=parquet_codec, require_signed=require_signed, mode="none")) or _root_matches_conductor_mode(r, store=store, parquet_codec=parquet_codec, require_signed=require_signed, mode="require") for r in adm_resolved):
        raise ClosedValidationError("retention_root_admission: admitted roots must match current or eligible historical closure policy")
    adm_filter = frozenset({r_loc.object_ref for r_loc in admitted_locs} | {ref for r in adm_resolved for ref in r.pinned_object_refs})
    adm_closure = _compute_reachability(admitted_locs, store=store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="require" if require_current_closure else "matching", pinned_cond_filter=None if require_current_closure else adm_filter)
    if frozenset(adm_closure.reachable_object_refs) != adm_filter: raise ClosedValidationError("retention_root_admission: admitted roots diverged from expected reachability closure")
    proposed = sort_artifact_locators((*b_head.live_root_locators, *admitted_locs), expected_type=RetentionRoot.SCHEMA, allow_empty=False)
    prop_dig, after_filter = compute_root_locator_set_digest(proposed, allow_empty=False), frozenset(b_objs | set(adm_closure.reachable_object_refs))
    after_closure = adm_closure if not b_head.live_root_locators else _compute_reachability(proposed, store=store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="matching", pinned_cond_filter=after_filter)
    if set(after_closure.reachable_object_refs) != (b_objs | set(adm_closure.reachable_object_refs)): raise ClosedValidationError("retention_root_admission: after reachability objects diverged from union")
    return proposed, prop_dig, b_objs, b_dig, adm_closure, after_closure

def _verify_release_roots_and_closures(
    *, b_head: RetentionRootSetHead, released_locs: tuple[ArtifactLocator, ...], claimed_rel_refs: tuple[str, ...],
    store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None, require_signed: bool,
) -> tuple[tuple[ArtifactLocator, ...], str, frozenset[str], str, ReachabilityClosure]:
    if not set(released_locs).issubset(b_head.live_root_locators):
        raise ClosedValidationError("retention_release: released_root_locators not subset of live_root_locators")
    exp_retained = sort_artifact_locators([r for r in b_head.live_root_locators if r not in set(released_locs)], expected_type=RetentionRoot.SCHEMA, allow_empty=True)
    b_objs, b_dig = _head_pinned_object_refs(b_head, store=store, parquet_codec=parquet_codec, require_signed=require_signed)
    ret_resolved = [_load_p1(store, r_loc, RetentionRoot, field_name="retained_root_locators[]", require_signed=require_signed) for r_loc in exp_retained]
    ret_filter = frozenset({r_loc.object_ref for r_loc in exp_retained} | {ref for r in ret_resolved for ref in r.pinned_object_refs})
    after_closure = _compute_reachability(exp_retained, store=store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="matching", pinned_cond_filter=ret_filter)
    ret_objs = frozenset(after_closure.reachable_object_refs)
    if not set(claimed_rel_refs).isdisjoint(ret_objs): raise ClosedValidationError("retention_release: released_object_refs overlaps objects reachable from retained roots")
    if set(claimed_rel_refs) != (b_objs - ret_objs): raise ClosedValidationError("retention_release: released_object_refs != (before_objects - retained_objects)")
    return exp_retained, compute_root_locator_set_digest(exp_retained, allow_empty=True), b_objs, b_dig, after_closure


class _StagedCommitStore:
    def __init__(self, base: CellObjectStorePort, staged: Mapping[str, bytes]) -> None: self._base, self._staged = base, staged
    def put_bytes(self, raw: bytes) -> str: raise ClosedValidationError("staged_store: read-only during verification")
    def put_json_artifact(self, schema_id: str, payload: Mapping[str, Any]) -> ArtifactLocator: raise ClosedValidationError("staged_store: read-only")
    def has_object(self, object_ref: str) -> bool: return object_ref in self._staged or self._base.has_object(object_ref)
    def get_bytes(self, object_ref: str, *, expected_size_bytes: int | None = None) -> bytes:
        if (raw := self._staged.get(object_ref)) is None: return self._base.get_bytes(object_ref, expected_size_bytes=expected_size_bytes)
        if expected_size_bytes is not None and len(raw) != expected_size_bytes: raise ClosedValidationError(f"{object_ref}: size mismatch")
        return raw
    def get_json_artifact(self, locator: ArtifactLocator) -> dict[str, Any]:
        if (raw := self._staged.get(locator.object_ref)) is None: return self._base.get_json_artifact(locator)
        if ArtifactLocator.for_canonical_bytes(locator.artifact_type, raw) != locator: raise ClosedValidationError("staged_store: locator digest mismatch")
        doc = loads_strict_json(raw)
        if doc.get("$schema") != locator.artifact_type: raise ClosedValidationError("staged_store: $schema mismatch")
        if callable(verify := getattr(self._base, "_verify_if_needed", None)) and locator.artifact_type != _KEY_REGISTRY_SCHEMA:
            verify(locator, doc)
        return doc


class RetentionRootSetService:
    """Linearizable one-way logical root-set CAS service (`absent -> reserved -> consumed | in_doubt`)."""

    def __init__(
        self, store: CellObjectStorePort, initial_head_locator: ArtifactLocator, *,
        parquet_codec: ParquetLandingCodecPort | None = None, require_signed: bool = False,
    ) -> None:
        checked_store = _check_store_and_codec(store, parquet_codec, require_signed)
        init_loc = _typed_locator(initial_head_locator, field_name="initial_head_locator", expected_type=RetentionRootSetHead.SCHEMA)
        init_head = _load_p1(checked_store, init_loc, RetentionRootSetHead, field_name="initial_head_locator", require_signed=require_signed)
        _compute_reachability((init_loc,), store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="none")
        _head_pinned_object_refs(init_head, store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed)
        self._store, self._parquet_codec, self._require_signed = checked_store, parquet_codec, require_signed
        self._head_locator, self._head = init_loc, init_head
        self._nonce_states: dict[str, ReservationStatus] = {}
        self._auth_states: dict[bytes, ReservationStatus] = {}
        self._used_ids: set[str] = {f"head:{init_head.head_id}"}

    def current_head(self) -> tuple[ArtifactLocator, RetentionRootSetHead]:
        """Return the current `(head_locator, RetentionRootSetHead)` pair."""
        return self._head_locator, self._head

    def reservation_status_for(self, authorization_locator: ArtifactLocator) -> ReservationStatus | None:
        """Return `'reserved' | 'consumed' | 'in_doubt'` for `authorization_locator`, or `None` if absent."""
        return self._auth_states.get(canonicalize_jcs(_typed_locator(authorization_locator, field_name="authorization_locator", expected_type=AuthorizationReceipt.SCHEMA).to_dict()))

    def _prepare_and_reserve(
        self, *, authorization_locator: ArtifactLocator, expected_action: str, expected_slot: str, expected_subject_cls: type[Any],
        result_key: str, proof_key: str, reservation_id: str, reserved_at_utc: str, cas_receipt_id: str, cas_linearization_id: str,
        committed_at_utc: str, new_head_id: str, execution_id: str, consumption_id: str, effect_proof_id: str,
        verified_at_utc: str, integrities: Mapping[str, P1Integrity] | None,
    ) -> tuple[ArtifactLocator, bytes, AuthorizationReceipt, AuthorizationReservationRecord, ArtifactLocator, dict[str, P1Integrity], set[str]]:
        post_ids = {f"{p}:{_strict_id(v, field_name=n)}" for p, n, v in (("cas", "cas_receipt_id", cas_receipt_id), ("lin", "cas_linearization_id", cas_linearization_id), ("head", "new_head_id", new_head_id), ("exec", "execution_id", execution_id), ("cons", "consumption_id", consumption_id), ("efp", "effect_proof_id", effect_proof_id))}
        resv_tag = f"resv:{_strict_id(reservation_id, field_name='reservation_id')}"
        if resv_tag in self._used_ids or (post_ids & self._used_ids):
            raise ClosedValidationError("retention_root_set_service: duplicate envelope or linearization ID")
        for nm, ts in (("reserved_at_utc", reserved_at_utc), ("committed_at_utc", committed_at_utc), ("verified_at_utc", verified_at_utc)):
            validate_envelope_timestamp_utc(ts, field_name=nm)
        r_us, c_us, v_us = _utc_micros(reserved_at_utc), _utc_micros(committed_at_utc), _utc_micros(verified_at_utc)
        if not (r_us <= c_us <= v_us):
            raise ClosedValidationError("retention_root_set_service: require reserved_at_utc <= committed_at_utc <= verified_at_utc")
        req_keys = frozenset({"reservation", "in_doubt_reservation", "new_head", "cas_receipt", result_key, "execution", "consumption", "effect_proof", proof_key})
        checked_ints = _validate_integrities_map(integrities, required_keys=req_keys, allowed_keys=req_keys | {"ambiguous_in_doubt_reservation"}, require_signed=self._require_signed)
        auth_loc = _typed_locator(authorization_locator, field_name="authorization_locator", expected_type=AuthorizationReceipt.SCHEMA)
        auth = _load_p1(self._store, auth_loc, AuthorizationReceipt, field_name="authorization_locator", require_signed=self._require_signed)
        if (auth.action, auth.dag_slot, type(auth.subject)) != (expected_action, expected_slot, expected_subject_cls) or not (_utc_micros(auth.issued_at_utc) <= r_us < _utc_micros(auth.valid_until_utc)):
            raise ClosedValidationError("retention_root_set_service: authorization action, slot, subject, or validity window mismatch")
        auth_key = canonicalize_jcs(auth_loc.to_dict())
        if auth_key in self._auth_states or auth.single_use_nonce in self._nonce_states:
            raise ClosedValidationError(f"retention_root_set_service: nonce {auth.single_use_nonce!r} already reserved/terminal")
        pre_seeds = _dedup_sorted_locators([self._head_locator, auth.migration_run_context_locator, *auth.predecessor_locators, *(() if auth.integrity is None else (auth.integrity.key_registry_snapshot_locator,)), *(v.key_registry_snapshot_locator for v in checked_ints.values())], field_name="reserve.seeds")
        _compute_reachability(pre_seeds, store=self._store, parquet_codec=self._parquet_codec, require_signed=self._require_signed, conductor_blob_mode="matching", pinned_cond_filter=frozenset())
        for k, reason in (("in_doubt_reservation", "pre_mutation_conflict_or_drift"), ("ambiguous_in_doubt_reservation", "ambiguous_external_effect")):
            if k in checked_ints:
                _reparse_exact(AuthorizationReservationRecord(reservation_id, auth.migration_run_context_locator, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, auth.subject, "in_doubt", reason, reserved_at_utc, checked_ints[k]), AuthorizationReservationRecord, label=k, require_signed=self._require_signed)  # type: ignore[arg-type]
        resv = _reparse_exact(AuthorizationReservationRecord(reservation_id, auth.migration_run_context_locator, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, auth.subject, "reserved", None, reserved_at_utc, checked_ints.get("reservation")), AuthorizationReservationRecord, label="reservation", require_signed=self._require_signed)
        resv_loc = self._store.put_json_artifact(AuthorizationReservationRecord.SCHEMA, resv.to_dict())
        self._used_ids.add(resv_tag)
        self._nonce_states[auth.single_use_nonce] = "reserved"
        self._auth_states[auth_key] = "reserved"
        return auth_loc, auth_key, auth, resv, resv_loc, checked_ints, post_ids

    def _quarantine_in_doubt(self, auth_key: bytes, auth: AuthorizationReceipt, auth_loc: ArtifactLocator, resv: AuthorizationReservationRecord, ints: Mapping[str, P1Integrity]) -> None:
        self._nonce_states[auth.single_use_nonce] = "in_doubt"
        self._auth_states[auth_key] = "in_doubt"
        in_doubt_int = ints["in_doubt_reservation"] if self._require_signed else ints.get("in_doubt_reservation")
        in_doubt_rec = _reparse_exact(AuthorizationReservationRecord(resv.reservation_id, auth.migration_run_context_locator, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, auth.subject, "in_doubt", "pre_mutation_conflict_or_drift", resv.reserved_at_utc, in_doubt_int), AuthorizationReservationRecord, label="in_doubt_reservation", require_signed=self._require_signed)
        self._store.put_json_artifact(AuthorizationReservationRecord.SCHEMA, in_doubt_rec.to_dict())

    def _build_cas_and_effect_envelopes(
        self, *, op: str, req_roots: tuple[ArtifactLocator, ...], next_roots: tuple[ArtifactLocator, ...], prop_dig: str,
        new_head_id: str, cas_receipt_id: str, cas_linearization_id: str, committed_at_utc: str, verified_at_utc: str,
        action_result_fn: Callable[[RetentionRootSetHead, RetentionRootSetCasReceipt], Any], auth: AuthorizationReceipt,
        auth_loc: ArtifactLocator, resv: AuthorizationReservationRecord, resv_loc: ArtifactLocator,
        execution_id: str, consumption_id: str, effect_proof_id: str, ints: Mapping[str, P1Integrity],
    ) -> tuple[RetentionRootSetHead, RetentionRootSetCasReceipt, Any, ExecutionReceipt, AuthorizationConsumptionRecord, EffectProof]:
        new_head = _reparse_exact(RetentionRootSetHead(new_head_id, self._head.cell_ref, self._head.head_epoch + 1, next_roots, self._head_locator, committed_at_utc, prop_dig, ints.get("new_head")), RetentionRootSetHead, label="new_head", require_signed=self._require_signed)
        proj = RetentionRootSetCasRequestProjection(op, self._head.head_epoch, self._head_locator.content_digest, req_roots, prop_dig)  # type: ignore[arg-type]
        cas_rec = _reparse_exact(RetentionRootSetCasReceipt(cas_receipt_id, self._head.cell_ref, op, proj, self._head_locator, self._head_locator.content_digest, self._head.head_epoch, new_head.locator(), new_head.locator().content_digest, new_head.head_epoch, "committed", cas_linearization_id, committed_at_utc, ints.get("cas_receipt")), RetentionRootSetCasReceipt, label="cas_receipt", require_signed=self._require_signed)  # type: ignore[arg-type]
        act_res = action_result_fn(new_head, cas_rec)
        act_loc = act_res.locator()
        ex = _reparse_exact(ExecutionReceipt(execution_id, auth.migration_run_context_locator, auth_loc, resv_loc, auth.single_use_nonce, auth.action, auth.dag_slot, auth.subject, "succeeded", act_loc, committed_at_utc, ints.get("execution")), ExecutionReceipt, label="execution", require_signed=self._require_signed)
        cn = _reparse_exact(AuthorizationConsumptionRecord(consumption_id, auth.migration_run_context_locator, auth_loc, auth_loc.content_digest, resv_loc, ex.locator(), auth.single_use_nonce, auth.action, auth.dag_slot, "consumed", committed_at_utc, ints.get("consumption")), AuthorizationConsumptionRecord, label="consumption", require_signed=self._require_signed)
        ef = _reparse_exact(EffectProof(effect_proof_id, auth.migration_run_context_locator, auth.action, auth.dag_slot, auth_loc, resv_loc, ex.locator(), cn.locator(), act_loc, verified_at_utc, ints.get("effect_proof")), EffectProof, label="effect_proof", require_signed=self._require_signed)
        verify_four_record_effect_proof(effect_proof=ef, authorization=auth, reservation=resv, execution=ex, consumption=cn, expected_action=auth.action, expected_dag_slot=auth.dag_slot, expected_result_type=act_loc.artifact_type, require_signed=self._require_signed)
        return new_head, cas_rec, act_res, ex, cn, ef

    def _commit_envelopes(
        self, *, new_head: RetentionRootSetHead, prior_envs: Sequence[Any], proof: _T, verifier_fn: Callable[..., _T],
        auth: AuthorizationReceipt, auth_loc: ArtifactLocator, resv: AuthorizationReservationRecord,
        ints: Mapping[str, P1Integrity], auth_key: bytes, post_ids: set[str],
    ) -> tuple[_T, ArtifactLocator]:
        self._used_ids.update(post_ids)
        staged = {env.locator().object_ref: canonicalize_jcs(env.to_dict()) for env in (*prior_envs, proof, new_head)}
        try:
            staged_store = _StagedCommitStore(self._store, staged)
            staged_store.get_json_artifact(proof.locator())
            verified = verifier_fn(proof, store=staged_store, parquet_codec=self._parquet_codec, require_signed=self._require_signed)
            for env in prior_envs:
                self._store.put_json_artifact(env.SCHEMA, env.to_dict())
            proof_loc = self._store.put_json_artifact(proof.SCHEMA, proof.to_dict())  # type: ignore[attr-defined]
            self._store.put_json_artifact(new_head.SCHEMA, new_head.to_dict())
        except ClosedValidationError:
            self._nonce_states[auth.single_use_nonce] = "in_doubt"
            self._auth_states[auth_key] = "in_doubt"
            amb_int = ints.get("ambiguous_in_doubt_reservation")
            if not self._require_signed or amb_int is not None:
                try:
                    amb_rec = _reparse_exact(AuthorizationReservationRecord(resv.reservation_id, auth.migration_run_context_locator, auth_loc, auth_loc.content_digest, auth.single_use_nonce, auth.action, auth.dag_slot, auth.subject, "in_doubt", "ambiguous_external_effect", resv.reserved_at_utc, amb_int), AuthorizationReservationRecord, label="ambiguous_in_doubt_reservation", require_signed=self._require_signed)
                    self._store.put_json_artifact(AuthorizationReservationRecord.SCHEMA, amb_rec.to_dict())
                except ClosedValidationError:
                    pass
            raise
        self._head_locator, self._head = new_head.locator(), new_head
        self._nonce_states[auth.single_use_nonce] = "consumed"
        self._auth_states[auth_key] = "consumed"
        return verified, proof_loc

    def _check_expected_head_and_expiry(self, auth: AuthorizationReceipt, target: Any, committed_at_utc: str) -> None:
        if _utc_micros(committed_at_utc) >= _utc_micros(auth.valid_until_utc) or (target.cell_ref, target.expected_root_set_head_locator, target.expected_root_set_head_epoch, target.expected_root_set_head_digest) != (self._head.cell_ref, self._head_locator, self._head.head_epoch, self._head_locator.content_digest):
            raise ClosedValidationError(f"{auth.action}: expired authorization or stale expected_root_set_head")

    def admit_roots(
        self, *, authorization_locator: ArtifactLocator, reservation_id: str, reserved_at_utc: str, cas_receipt_id: str,
        cas_linearization_id: str, committed_at_utc: str, new_head_id: str, execution_id: str, consumption_id: str,
        effect_proof_id: str, verified_at_utc: str, integrities: Mapping[str, P1Integrity] | None = None,
    ) -> tuple[RetentionRootAdmissionProof, ArtifactLocator]:
        """Atomically verify reachability closure, commit live-root admission CAS, and emit proof."""
        auth_loc, auth_key, auth, resv, resv_loc, ints, post_ids = self._prepare_and_reserve(
            authorization_locator=authorization_locator, expected_action="retention_root_admission", expected_slot="retention_root_admission_effect_proof",
            expected_subject_cls=RetentionRootAdmissionTarget, result_key="admission_result", proof_key="admission_proof",
            reservation_id=reservation_id, reserved_at_utc=reserved_at_utc, cas_receipt_id=cas_receipt_id, cas_linearization_id=cas_linearization_id,
            committed_at_utc=committed_at_utc, new_head_id=new_head_id, execution_id=execution_id, consumption_id=consumption_id,
            effect_proof_id=effect_proof_id, verified_at_utc=verified_at_utc, integrities=integrities,
        )
        try:
            target: RetentionRootAdmissionTarget = auth.subject  # type: ignore[assignment]
            self._check_expected_head_and_expiry(auth, target, committed_at_utc)
            _compute_reachability((auth_loc, self._head_locator, auth.migration_run_context_locator), store=self._store, parquet_codec=self._parquet_codec, require_signed=self._require_signed, conductor_blob_mode="matching", pinned_cond_filter=frozenset())
            proposed, prop_dig, _, b_dig, adm_cl, after_cl = _verify_admission_roots_and_closures(b_head=self._head, admitted_locs=target.admitted_root_locators, run_loc=auth.migration_run_context_locator, store=self._store, parquet_codec=self._parquet_codec, require_signed=self._require_signed)
            if (target.admitted_object_refs, target.before_reachability_graph_digest, target.after_reachability_graph_digest, target.proposed_root_set_digest) != (adm_cl.reachable_object_refs, b_dig, after_cl.reachability_graph_digest, prop_dig):
                raise ClosedValidationError("retention_root_admission: target object set or reachability digest mismatch")
            mk_res = lambda nh, cr: _reparse_exact(RetentionRootAdmissionResult(auth.migration_run_context_locator, self._head.cell_ref, cr.locator(), cr.locator().content_digest, cas_linearization_id, self._head_locator, self._head_locator.content_digest, nh.locator(), nh.locator().content_digest, target.admitted_root_locators, target.admitted_object_refs, "admitted", committed_at_utc, ints.get("admission_result")), RetentionRootAdmissionResult, label="admission_result", require_signed=self._require_signed)  # noqa: E731
            nh, cas_rec, adm_res, ex, cn, ef = self._build_cas_and_effect_envelopes(op="admit_roots", req_roots=target.admitted_root_locators, next_roots=proposed, prop_dig=prop_dig, new_head_id=new_head_id, cas_receipt_id=cas_receipt_id, cas_linearization_id=cas_linearization_id, committed_at_utc=committed_at_utc, verified_at_utc=verified_at_utc, action_result_fn=mk_res, auth=auth, auth_loc=auth_loc, resv=resv, resv_loc=resv_loc, execution_id=execution_id, consumption_id=consumption_id, effect_proof_id=effect_proof_id, ints=ints)
            proof = _reparse_exact(RetentionRootAdmissionProof(auth.migration_run_context_locator, self._head.cell_ref, ef.locator(), adm_res.locator(), cas_rec.locator(), self._head_locator, nh.locator(), target.admitted_root_locators, target.admitted_object_refs, b_dig, after_cl.reachability_graph_digest, verified_at_utc, ints.get("admission_proof")), RetentionRootAdmissionProof, label="admission_proof", require_signed=self._require_signed)
            _check_key_registry_consistency(auth, resv, nh, cas_rec, adm_res, ex, cn, ef, proof)
        except ClosedValidationError:
            self._quarantine_in_doubt(auth_key, auth, auth_loc, resv, ints)
            raise
        return self._commit_envelopes(new_head=nh, prior_envs=(cas_rec, adm_res, ex, cn, ef), proof=proof, verifier_fn=verify_retention_root_admission_proof, auth=auth, auth_loc=auth_loc, resv=resv, ints=ints, auth_key=auth_key, post_ids=post_ids)

    def release_roots(
        self, *, authorization_locator: ArtifactLocator, reservation_id: str, reserved_at_utc: str, cas_receipt_id: str,
        cas_linearization_id: str, committed_at_utc: str, new_head_id: str, execution_id: str, consumption_id: str,
        effect_proof_id: str, verified_at_utc: str, integrities: Mapping[str, P1Integrity] | None = None,
    ) -> tuple[RetentionReleaseProof, ArtifactLocator]:
        """Atomically verify retained non-reachability, commit logical unpin CAS, and emit proof."""
        auth_loc, auth_key, auth, resv, resv_loc, ints, post_ids = self._prepare_and_reserve(
            authorization_locator=authorization_locator, expected_action="retention_release", expected_slot="retention_release_effect_proof",
            expected_subject_cls=RetentionReleaseTarget, result_key="release_result", proof_key="release_proof",
            reservation_id=reservation_id, reserved_at_utc=reserved_at_utc, cas_receipt_id=cas_receipt_id, cas_linearization_id=cas_linearization_id,
            committed_at_utc=committed_at_utc, new_head_id=new_head_id, execution_id=execution_id, consumption_id=consumption_id,
            effect_proof_id=effect_proof_id, verified_at_utc=verified_at_utc, integrities=integrities,
        )
        try:
            target: RetentionReleaseTarget = auth.subject  # type: ignore[assignment]
            self._check_expected_head_and_expiry(auth, target, committed_at_utc)
            _compute_reachability((auth_loc, self._head_locator, auth.migration_run_context_locator), store=self._store, parquet_codec=self._parquet_codec, require_signed=self._require_signed, conductor_blob_mode="matching", pinned_cond_filter=frozenset())
            retained_roots, prop_dig, _, b_dig, after_cl = _verify_release_roots_and_closures(b_head=self._head, released_locs=target.released_root_locators, claimed_rel_refs=target.released_object_refs, store=self._store, parquet_codec=self._parquet_codec, require_signed=self._require_signed)
            if (target.retained_root_locators, target.before_reachability_graph_digest, target.after_reachability_graph_digest, target.proposed_root_set_digest) != (retained_roots, b_dig, after_cl.reachability_graph_digest, prop_dig):
                raise ClosedValidationError("retention_release: retained roots or reachability digest mismatch")
            mk_res = lambda nh, cr: _reparse_exact(RetentionReleaseResult(auth.migration_run_context_locator, self._head.cell_ref, cr.locator(), cr.locator().content_digest, cas_linearization_id, self._head_locator, self._head_locator.content_digest, nh.locator(), nh.locator().content_digest, target.released_root_locators, target.released_object_refs, "logically_unpinned", committed_at_utc, ints.get("release_result")), RetentionReleaseResult, label="release_result", require_signed=self._require_signed)  # noqa: E731
            nh, cas_rec, rel_res, ex, cn, ef = self._build_cas_and_effect_envelopes(op="release_roots", req_roots=target.released_root_locators, next_roots=retained_roots, prop_dig=prop_dig, new_head_id=new_head_id, cas_receipt_id=cas_receipt_id, cas_linearization_id=cas_linearization_id, committed_at_utc=committed_at_utc, verified_at_utc=verified_at_utc, action_result_fn=mk_res, auth=auth, auth_loc=auth_loc, resv=resv, resv_loc=resv_loc, execution_id=execution_id, consumption_id=consumption_id, effect_proof_id=effect_proof_id, ints=ints)
            proof = _reparse_exact(RetentionReleaseProof(auth.migration_run_context_locator, self._head.cell_ref, ef.locator(), rel_res.locator(), cas_rec.locator(), self._head_locator, nh.locator(), target.released_root_locators, retained_roots, target.released_object_refs, after_cl.reachable_object_refs, b_dig, after_cl.reachability_graph_digest, True, verified_at_utc, ints.get("release_proof")), RetentionReleaseProof, label="release_proof", require_signed=self._require_signed)
            _check_key_registry_consistency(auth, resv, nh, cas_rec, rel_res, ex, cn, ef, proof)
        except ClosedValidationError:
            self._quarantine_in_doubt(auth_key, auth, auth_loc, resv, ints)
            raise
        return self._commit_envelopes(new_head=nh, prior_envs=(cas_rec, rel_res, ex, cn, ef), proof=proof, verifier_fn=verify_retention_release_proof, auth=auth, auth_loc=auth_loc, resv=resv, ints=ints, auth_key=auth_key, post_ids=post_ids)


def _load_and_verify_proof_backbone(
    proof: Any, *, result_loc: ArtifactLocator, result_cls: type[_T], expected_action: str, expected_slot: str,
    expected_cas_op: str, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None, require_signed: bool,
) -> tuple[AuthorizationReceipt, _T, RetentionRootSetCasReceipt, RetentionRootSetHead, RetentionRootSetHead]:
    ef = _load_p1(store, proof.effect_proof_locator, EffectProof, field_name="proof.effect_proof_locator", require_signed=require_signed)
    auth = _load_p1(store, ef.authorization_locator, AuthorizationReceipt, field_name="ef.authorization_locator", require_signed=require_signed)
    resv = _load_p1(store, ef.reservation_locator, AuthorizationReservationRecord, field_name="ef.reservation_locator", require_signed=require_signed)
    ex = _load_p1(store, ef.execution_locator, ExecutionReceipt, field_name="ef.execution_locator", require_signed=require_signed)
    cn = _load_p1(store, ef.consumption_locator, AuthorizationConsumptionRecord, field_name="ef.consumption_locator", require_signed=require_signed)
    verify_four_record_effect_proof(effect_proof=ef, authorization=auth, reservation=resv, execution=ex, consumption=cn, expected_action=expected_action, expected_dag_slot=expected_slot, expected_result_type=result_cls.SCHEMA, require_signed=require_signed)  # type: ignore[attr-defined]
    res = _load_p1(store, result_loc, result_cls, field_name="proof.action_result_locator", require_signed=require_signed)
    cas = _load_p1(store, proof.cas_receipt_locator, RetentionRootSetCasReceipt, field_name="proof.cas_receipt_locator", require_signed=require_signed)
    b_head = _load_p1(store, proof.before_head_locator, RetentionRootSetHead, field_name="proof.before_head_locator", require_signed=require_signed)
    a_head = _load_p1(store, proof.after_head_locator, RetentionRootSetHead, field_name="proof.after_head_locator", require_signed=require_signed)
    _check_key_registry_consistency(auth, resv, ex, cn, ef, res, cas, a_head, proof)
    backbone_seeds = _dedup_sorted_locators([proof.effect_proof_locator, result_loc, proof.cas_receipt_locator, proof.before_head_locator, proof.after_head_locator, proof.migration_run_context_locator, *(() if proof.integrity is None else (proof.integrity.key_registry_snapshot_locator,))], field_name="proof.backbone")
    _compute_reachability(backbone_seeds, store=store, parquet_codec=parquet_codec, require_signed=require_signed, conductor_blob_mode="matching", pinned_cond_filter=frozenset())
    times = (_utc_micros(auth.issued_at_utc), _utc_micros(resv.reserved_at_utc), _utc_micros(cas.committed_at_utc), _utc_micros(ex.executed_at_utc), _utc_micros(cn.consumed_at_utc), _utc_micros(ef.verified_at_utc), _utc_micros(proof.verified_at_utc))
    chronology_ok = all(times[i] <= times[i + 1] for i in range(len(times) - 1)) and times[3] < _utc_micros(auth.valid_until_utc) and _utc_micros(b_head.issued_at_utc) <= times[2] and _utc_micros(a_head.issued_at_utc) == times[2] and _utc_micros(res.completed_at_utc) == times[2]
    if (
        not chronology_ok or ef.action_result_locator != result_loc or auth.migration_run_context_locator != proof.migration_run_context_locator
        or (b_head.cell_ref, a_head.cell_ref, cas.cell_ref, res.cell_ref) != (proof.cell_ref,) * 4  # type: ignore[attr-defined]
        or (a_head.head_epoch, a_head.predecessor_head_locator) != (b_head.head_epoch + 1, proof.before_head_locator)
        or (cas.operation, cas.expected_old_head_locator, cas.expected_old_epoch, cas.committed_new_head_locator, cas.committed_new_epoch) != (expected_cas_op, proof.before_head_locator, b_head.head_epoch, proof.after_head_locator, a_head.head_epoch)
        or (res.migration_run_context_locator, res.cas_receipt_locator, res.cas_linearization_id, res.before_head_locator, res.after_head_locator) != (proof.migration_run_context_locator, proof.cas_receipt_locator, cas.cas_linearization_id, proof.before_head_locator, proof.after_head_locator)  # type: ignore[attr-defined]
    ):
        raise ClosedValidationError("retention_proof: chronology, effect chain, head lineage, or CAS receipt mismatch")
    return auth, res, cas, b_head, a_head


def verify_retention_root_admission_proof(
    proof: RetentionRootAdmissionProof, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None = None, require_signed: bool = False,
) -> RetentionRootAdmissionProof:
    """Independently verify `RetentionRootAdmissionProof`, effect chain, CAS, and full reachability."""
    checked_store = _check_store_and_codec(store, parquet_codec, require_signed)
    fresh = _reparse_exact(proof, RetentionRootAdmissionProof, label="proof", require_signed=require_signed)
    auth, res, cas, b_head, a_head = _load_and_verify_proof_backbone(fresh, result_loc=fresh.admission_result_locator, result_cls=RetentionRootAdmissionResult, expected_action="retention_root_admission", expected_slot="retention_root_admission_effect_proof", expected_cas_op="admit_roots", store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed)
    proposed, prop_dig, b_objs, b_dig, adm_cl, after_cl = _verify_admission_roots_and_closures(b_head=b_head, admitted_locs=fresh.admitted_root_locators, run_loc=fresh.migration_run_context_locator, store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed, require_current_closure=False)
    a_objs, a_dig = (frozenset(after_cl.reachable_object_refs), after_cl.reachability_graph_digest) if a_head.live_root_locators == proposed else _head_pinned_object_refs(a_head, store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed)
    exp_target = RetentionRootAdmissionTarget(fresh.migration_run_context_locator, fresh.cell_ref, fresh.before_head_locator, b_head.head_epoch, fresh.before_head_locator.content_digest, fresh.admitted_root_locators, adm_cl.reachable_object_refs, b_dig, a_dig, prop_dig)
    exp_proj = RetentionRootSetCasRequestProjection("admit_roots", b_head.head_epoch, fresh.before_head_locator.content_digest, fresh.admitted_root_locators, prop_dig)
    if (a_head.live_root_locators, a_head.root_set_digest, cas.cas_request_projection, auth.subject) != (proposed, prop_dig, exp_proj, exp_target) or (res.admitted_root_locators, res.admitted_object_refs, fresh.admitted_object_refs) != (fresh.admitted_root_locators, adm_cl.reachable_object_refs, adm_cl.reachable_object_refs) or a_objs != (b_objs | set(adm_cl.reachable_object_refs)) or (fresh.before_reachability_graph_digest, fresh.after_reachability_graph_digest) != (b_dig, a_dig):
        raise ClosedValidationError("retention_root_admission_proof: reachability closure or subject mismatch")
    return fresh


def verify_retention_release_proof(
    proof: RetentionReleaseProof, *, store: CellObjectStorePort, parquet_codec: ParquetLandingCodecPort | None = None, require_signed: bool = False,
) -> RetentionReleaseProof:
    """Independently verify `RetentionReleaseProof`, non-vacuous retained non-reachability, and zero deletion."""
    checked_store = _check_store_and_codec(store, parquet_codec, require_signed)
    fresh = _reparse_exact(proof, RetentionReleaseProof, label="proof", require_signed=require_signed)
    auth, res, cas, b_head, a_head = _load_and_verify_proof_backbone(fresh, result_loc=fresh.release_result_locator, result_cls=RetentionReleaseResult, expected_action="retention_release", expected_slot="retention_release_effect_proof", expected_cas_op="release_roots", store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed)
    exp_retained, prop_dig, b_objs, b_dig, _ = _verify_release_roots_and_closures(b_head=b_head, released_locs=fresh.released_root_locators, claimed_rel_refs=fresh.released_object_refs, store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed)
    ret_objs, a_dig = _head_pinned_object_refs(a_head, store=checked_store, parquet_codec=parquet_codec, require_signed=require_signed)
    exp_rel_refs = sort_cell_object_refs(b_objs - ret_objs, allow_empty=True)
    exp_ret_refs = sort_cell_object_refs(ret_objs, allow_empty=True)
    exp_target = RetentionReleaseTarget(fresh.migration_run_context_locator, fresh.cell_ref, fresh.before_head_locator, b_head.head_epoch, fresh.before_head_locator.content_digest, fresh.released_root_locators, exp_retained, exp_rel_refs, b_dig, a_dig, prop_dig)
    exp_proj = RetentionRootSetCasRequestProjection("release_roots", b_head.head_epoch, fresh.before_head_locator.content_digest, fresh.released_root_locators, prop_dig)
    if (fresh.retained_root_locators, a_head.live_root_locators, a_head.root_set_digest, cas.cas_request_projection, auth.subject) != (exp_retained, exp_retained, prop_dig, exp_proj, exp_target) or (res.released_root_locators, res.released_object_refs, fresh.released_object_refs, fresh.retained_object_refs) != (fresh.released_root_locators, exp_rel_refs, exp_rel_refs, exp_ret_refs) or (fresh.before_reachability_graph_digest, fresh.after_reachability_graph_digest) != (b_dig, a_dig) or any(not checked_store.has_object(ref) for ref in b_objs):
        raise ClosedValidationError("retention_release_proof: non-vacuous release delta, subject, or store integrity mismatch")
    return fresh


__all__ = ["ReachabilityClosure", "RetentionRootSetService", "WheelObjectLocator", "build_retention_root", "compute_retention_reachability_graph", "head_pinned_object_refs", "verify_retention_release_proof", "verify_retention_root", "verify_retention_root_admission_proof"]
