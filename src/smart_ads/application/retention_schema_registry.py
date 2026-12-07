"""Retention schema registry: closed schema sets and the typed parser table (ADR-0001 §12.4, S16/S17).

Extracted from the retention service module so the eight S17 terminal schemas can move from the
canonicalize-only standalone set into typed P1 classes without growing that module.

This module has no dependency on the retention service module (no import cycle).
``_schema_parsers`` imports the effect-envelope validator lazily because ``retention_effect_checks``
imports the constants defined here.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import cache
from types import MappingProxyType
from typing import Any, Final

from smart_ads.analytics import (
    AnalysisExecution, AnalysisPolicy, AnalysisReplayInputBundle, AnalysisResult, AnalysisResultSchema, AnalyticalCertificationRecord, Finding, FormulaBundle, RegressionFixtureV1, ReportExecution,
)
from smart_ads.contracts import AdmittedCollection, BaseMetricDefinition, CollectionResult, GitArtifactProvenance, canonicalize_jcs
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, ConsumerFeatureFlagContract, IbviAdsDelegationContext, IbviAdsDelegationContract
from smart_ads.contracts.effects import AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord, EffectProof, ExecutionReceipt
from smart_ads.contracts.negative_security import NegativeSecurityTestReport
from smart_ads.contracts.operational_evidence import OperationalReadEvidence, SanitizedCandidateFactSet
from smart_ads.contracts.retention import (
    RetentionReleaseProof, RetentionReleaseResult, RetentionRoot, RetentionRootAdmissionProof, RetentionRootAdmissionResult, RetentionRootSetCasReceipt, RetentionRootSetHead,
)
from smart_ads.contracts.seam import LegacySeamContract, LegacySeamRelease, SeamParityRecord
from smart_ads.domain import (
    CapabilityInvalidationTransition, CapabilityRevalidationTransition, CurationExecution, DatasetCatalog, DatasetCatalogCutReceipt, DatasetCatalogGenesisConsumptionRecord, DatasetCatalogGenesisRecord, DatasetSnapshot, ExpectedResourceInventory, GenerationManifest, PipeboardPhase1Contract, PrivateRegistrySnapshot,
)
from smart_ads.ports.cell_runtime import ClockAttestation

_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"

_S16_SCHEMAS: Final[frozenset[str]] = frozenset(
    f"smart_ads/{n}/v1"
    for n in (
        "stabilization_hour_bucket", "stabilization_period_completion_record",
        "incident_rollback_result", "incident_rollback_receipt",
    )
)
_S17_SCHEMAS: Final[frozenset[str]] = frozenset(
    f"smart_ads/{n}/v1"
    for n in (
        "legacy_deployment_state_snapshot", "legacy_surface_enumeration_contract",
        "legacy_deployment_readback", "legacy_read_endpoint_inventory",
        "retirement_execution_result", "retirement_hour_bucket",
        "retirement_verification_record", "migration_completion_record",
    )
)
_POST_CUTOVER_SCHEMAS: Final[frozenset[str]] = _S16_SCHEMAS | _S17_SCHEMAS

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

# 21 schemas that stay canonicalize-only. The eight S17 schemas are typed P1 classes (see ``_s17_p1_classes``).
_OTHER_ADR_STANDALONE_SCHEMAS: Final[frozenset[str]] = frozenset(
    f"smart_ads/{n}/v1"
    for n in (
        "artifact_contract_inventory current_key_state current_key_state_head decomposition_manifest "
        "decomposition_manifest_head delivery_mode_decision_receipt gate2_approval_receipt "
        "gate2_authority_policy gov1_convergence_record "
        "key_authorization_registry key_state_anti_rollback_checkpoint "
        "legacy_step2_implementation_evidence "
        "live_certification_certificate live_certification_head live_certification_transition "
        "mcp_rejection_matrix_report migration_run_context "
        "protected_merge_evidence sealed_sandbox_profile "
        "wheel_boundary_report wheel_build_provenance"
    ).split()
)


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


def _s17_p1_classes() -> tuple[type[Any], ...]:
    from smart_ads.contracts import (
        LegacyDeploymentReadback, LegacyDeploymentStateSnapshot, LegacyReadEndpointInventory,
        LegacySurfaceEnumerationContract, MigrationCompletionRecord, RetirementExecutionResult,
        RetirementHourBucket, RetirementVerificationRecord,
    )
    return (
        LegacyDeploymentStateSnapshot, LegacySurfaceEnumerationContract, LegacyDeploymentReadback,
        LegacyReadEndpointInventory, RetirementExecutionResult, RetirementHourBucket,
        RetirementVerificationRecord, MigrationCompletionRecord,
    )


def _s12_to_s17_p1_classes() -> tuple[type[Any], ...]:
    """All S12-S16 P1 classes (35) followed by the eight S17 terminal classes."""
    return (*_s12_to_s16_p1_classes(), *_s17_p1_classes())


def _base_p1_classes() -> tuple[type[Any], ...]:
    from smart_ads.reconciliation import Certification7ARecord, Certification7BRecord, NativeRequestProjection, ToleranceProfile
    return (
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
        ConsumerFeatureFlagContract, ConsumerDeploymentReadback,
    )


@cache
def _schema_parsers() -> Mapping[str, Callable[[Mapping[str, Any], bool], Any]]:
    from smart_ads.application.retention_effect_checks import _validate_non_pr4_effect_envelope
    p1_classes: tuple[type[Any], ...] = (*_base_p1_classes(), *_s12_to_s17_p1_classes())
    effects = (AuthorizationReceipt, AuthorizationReservationRecord, ExecutionReceipt, AuthorizationConsumptionRecord, EffectProof)
    out: dict[str, Callable[[Mapping[str, Any], bool], Any]] = {c.SCHEMA: (lambda d, req, _c=c: _c.from_dict(d, require_signed=req)) for c in p1_classes}
    out[RegressionFixtureV1.SCHEMA] = lambda d, _req: RegressionFixtureV1.from_dict(d)
    out.update({sch: (lambda d, _req: canonicalize_jcs(d)) for sch in _OTHER_ADR_STANDALONE_SCHEMAS})
    out.update({c.SCHEMA: (lambda d, req, _c=c: _validate_non_pr4_effect_envelope(d, _c, require_signed=req)) for c in effects})
    return MappingProxyType(out)


__all__ = [
    "_OTHER_ADR_EFFECT_SPECS", "_OTHER_ADR_STANDALONE_SCHEMAS", "_POST_CUTOVER_SCHEMAS", "_RUN_CONTEXT_SCHEMA",
    "_S16_SCHEMAS", "_S17_SCHEMAS", "_s12_to_s17_p1_classes", "_schema_parsers",
]
