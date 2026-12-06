"""Pure closed contracts, RFC 8785 JCS, 3-layer digests, scalar grammars, numerics, and schemas."""
from __future__ import annotations

from smart_ads.contracts.activation_reconciliation import ReservationReconciliationRecord, SmartAdsLiveReadActivationReceipt
from smart_ads.contracts.consumer import (
    ConsumerDeploymentReadback, ConsumerFeatureFlagContract, IbviAdsDelegationContext, IbviAdsDelegationContract,
    ReadEntrypointSelector, TripartiteCanonicalSide, TripartiteConsumerSide, TripartiteGitArtifactRef, TripartiteLegacySide,
    TripartiteTarget, compute_capture_replay_digest, compute_consumer_contract_digest, compute_tripartite_digest,
)
from smart_ads.contracts.effects import (
    EFFECT_ACTION_MATRIX, AuthorizationConsumptionRecord, AuthorizationReceipt, AuthorizationReservationRecord,
    EffectActionSpec, EffectProof, EffectSubject, ExecutionReceipt, InDoubtReason, ProviderCallTarget,
    ReservationStatus, RetentionReleaseTarget, RetentionRootAdmissionTarget, parse_effect_subject,
    sort_artifact_locators, sort_cell_object_refs, validate_cell_object_ref, verify_four_record_effect_proof,
)
from smart_ads.contracts.fork_adjudication import DecompositionForkAdjudication
from smart_ads.contracts.gate3 import (
    Gate3CertificationFingerprintContract, Gate3EvidencePacket, Gate3FreshnessProfile,
    Gate3ReferenceClientIdentity, Gate3SelectionReceipt,
)
from smart_ads.contracts.gate4_cutover import (
    CUTOVER_EXECUTION_RESULT_SCHEMA, CUTOVER_ROUTING_TARGET, CUTOVER_TARGET_KEYS, CUTOVER_TARGET_KIND,
    GATE4_CUTOVER_SCHEMAS, GATE4_FRESHNESS_PROFILE_SCHEMA, GATE4_MAXIMUM_AGE_SECONDS, GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS,
    GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS, GATE4_VALID_UNTIL_DERIVATION_RULE, GATE4_VERIFICATION_RECORD_SCHEMA,
    CutoverExecutionResult, CutoverTarget, Gate4FreshnessProfile, Gate4VerificationRecord,
    compute_gate4_valid_until_utc, validate_cutover_target_subject,
)
from smart_ads.contracts.git_provenance import (
    GitArtifactProvenance, compute_git_blob_oid, sort_git_provenance_locators, verify_git_provenance_against_bytes,
)
from smart_ads.contracts.incident_rollback import (
    DISQUALIFYING_EVIDENCE_SCHEMAS, INCIDENT_ROLLBACK_ACTION, INCIDENT_ROLLBACK_DAG_SLOT,
    INCIDENT_ROLLBACK_RECEIPT_SCHEMA, INCIDENT_ROLLBACK_RESULT_SCHEMA, INCIDENT_ROLLBACK_SCHEMAS,
    INCIDENT_ROLLBACK_TARGET_KEYS, INCIDENT_ROLLBACK_TARGET_KIND, IncidentRollbackReceipt,
    IncidentRollbackResult, IncidentRollbackTarget, validate_incident_rollback_target_subject,
)
from smart_ads.contracts.jcs import (
    ADR_DATA_DOMAIN_PREFIXES, ADR_P1_DOMAIN_PREFIXES, MAX_JCS_SAFE_INT, MIN_JCS_SAFE_INT,
    SUPPLEMENTAL_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, decode_strict_base64,
    domain_jcs_sha256, jcs_sha256, loads_strict_json, p1_content_digest, p1_preimage, p1_signing_message,
    self_digest_jcs_sha256, sort_by_jcs_key, sort_utf8_strings,
)
from smart_ads.contracts.legacy_deployment import (
    DEPLOYMENT_CONFIG_EXECUTION_RESULT_SCHEMA, EFFECTIVE_DEPLOYMENT_STATES, GIT_ARTIFACT_PROVENANCE_SCHEMA,
    LEGACY_DEPLOYMENT_READBACK_SCHEMA, LEGACY_DEPLOYMENT_SCHEMAS, LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA,
    LEGACY_SEAM_CONTRACT_SCHEMA, LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA, OPERATION_IDENTITY_KEYS,
    PERMITTED_SOURCE_ARTIFACT_TYPES, PERMITTED_SOURCE_ARTIFACT_TYPE_SET, SNAPSHOT_ROOT_ARTIFACT_TYPES,
    WHEEL_BUILD_PROVENANCE_SCHEMA, EffectiveOperation, LegacyDeploymentReadback, LegacyDeploymentStateSnapshot,
    LegacySurfaceEnumerationContract, compute_deployment_source_set_digest, operation_identity_dict,
)
from smart_ads.contracts.legacy_inventory import (
    CLASSIFICATION_PLANES, LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA, PLANE_PRESERVE_WRITE, PLANE_RETIRE_READ,
    PRESERVED_WRITE_CLASSES, PRESERVED_WRITE_CLASS_SET, ClassifiedOperation, LegacyReadEndpointInventory,
    compute_legacy_read_write_disjointness_digest, compute_legacy_static_source_set_digest,
    compute_preserved_write_id_set_digest, compute_retired_read_id_set_digest, require_classification_matches_readback,
)
from smart_ads.contracts.migration_completion import (
    MIGRATION_COMPLETION_RECORD_SCHEMA, MIGRATION_COMPLETION_SCHEMAS, MigrationCompletionRecord,
)
from smart_ads.contracts.negative_security import (
    MANDATORY_7A_NEGATIVE_CASES, PINNED_7A_NEGATIVE_SUITE_DIGEST, SANDBOX_PROFILE_ID, SANDBOX_RESOURCES_VERSION,
    NegativeSecurityCase, NegativeSecurityRun, NegativeSecurityTestReport, SandboxResourceLimits,
    SandboxRuntimeReadback, SandboxTermination, SandboxUsageCounters, compute_negative_run_execution_binding_digest,
    evaluate_breach_predicates, verify_negative_security_report_against_profile,
)
from smart_ads.contracts.numerics import (
    MAX_INT64, PHASE1_BASE_METRICS, PHASE1_DIMENSIONS, PHASE1_METRIC_NAME_TO_REF, PHASE1_METRIC_REF_TO_NAME,
    PROVIDER_PRESENCE_TO_UNKNOWN_REASON, AggregationSemantics, BaseMetricDefinition, CalculationStatus,
    CurrencyRule, MetricOrigin, NumericStateRow, PresenceStatus, ProviderPresenceStatus, UnitType,
    UnknownReason, ValueType, parse_brl_decimal_to_minor_units, validate_numeric_state,
)
from smart_ads.contracts.operational_evidence import (
    AlgorithmProvenanceIdentity, OperationalReadEvidence, SanitizedCandidateFactSet,
)
from smart_ads.contracts.pre_cutover_effects import (
    DEPLOYMENT_RESULT_VERIFIED_STATUS, PRE_CUTOVER_EFFECT_SCHEMAS, DeploymentConfigExecutionResult,
    DeploymentTarget, WorkloadIdentityExecutionResult, WorkloadIdentityTarget,
    validate_deployment_subject, validate_workload_identity_subject,
)
from smart_ads.contracts.readiness_attestation import (
    READINESS_ATTESTATION_PAYLOAD_SCHEMA, READINESS_ATTESTATION_SCHEMA, READINESS_ATTESTATION_SCHEMAS,
    READINESS_ATTESTATION_TARGET_KEYS, READINESS_ATTESTATION_TARGET_KIND, ReadinessAttestation,
    ReadinessAttestationPayload, ReadinessAttestationTarget, validate_readiness_attestation_subject,
)
from smart_ads.contracts.readiness_manifest import (
    LIVE_CERTIFICATION_HEAD_SCHEMA, LIVE_CERTIFICATION_TRANSITION_SCHEMA, MANIFEST_PREREQUISITE_SLOTS,
    MANIFEST_SCHEMAS, MANIFEST_VALIDATION_RECORD_SCHEMA, MIGRATION_MANIFEST_SCHEMA,
    ManifestPrerequisiteSlot, ManifestValidationRecord, MigrationManifest,
    compute_effect_proof_set_digest, compute_resolved_graph_digest,
)
from smart_ads.contracts.retention import (
    RetentionCasOperation, RetentionReleaseProof, RetentionReleaseResult, RetentionRoot,
    RetentionRootAdmissionProof, RetentionRootAdmissionResult, RetentionRootSetCasReceipt,
    RetentionRootSetCasRequestProjection, RetentionRootSetHead,
    compute_object_ref_set_digest, compute_root_locator_set_digest,
)
from smart_ads.contracts.retirement import (
    RETIREMENT_ACTION, RETIREMENT_BUCKET_COUNT, RETIREMENT_DAG_SLOT, RETIREMENT_EXECUTION_RESULT_SCHEMA,
    RETIREMENT_HOUR_BUCKET_SCHEMA, RETIREMENT_HOUR_MICROS, RETIREMENT_MONITOR_HEARTBEAT_COUNT,
    RETIREMENT_REQUIRED_GAP_COUNT, RETIREMENT_SCHEMAS, RETIREMENT_TARGET_KEYS, RETIREMENT_TARGET_KIND,
    RETIREMENT_VERIFICATION_RECORD_SCHEMA, RETIREMENT_WINDOW_MICROS, RetiredReadCallObservation,
    RetirementExecutionResult, RetirementHourBucket, RetirementTarget, RetirementVerificationRecord,
    compute_retirement_bucket_window, compute_retirement_coverage_end_utc, validate_retirement_target_subject,
)
from smart_ads.contracts.rollback_events import (
    FeatureFlagAckRecord, FeatureFlagReadbackRecord, RollbackDrainRecord, RollbackToggleEvent,
)
from smart_ads.contracts.rollback_execution import (
    ROLLBACK_TARGET_SUBJECT_KEYS, ROLLBACK_TARGET_SUBJECT_KIND, RollbackQueryEntry, RollbackQueryLog,
    RollbackTestReceipt, RollbackToggleResult, validate_rollback_target_subject,
)
from smart_ads.contracts.rollback_protocol import (
    PrestateFlagProbe, PrestateHealthProbe, RollbackPrestateRecord, RollbackTestProtocol,
)
from smart_ads.contracts.scalars import (
    CANONICAL_RESOURCE_REF_RE, ClosedValidationError, parse_iso_date, parse_timestamp_utc_micros,
    require_exact_keys, require_mapping, validate_currency_iso4217, validate_ed25519_key_id,
    validate_envelope_timestamp_utc, validate_hex40, validate_iso_date, validate_non_empty_str,
    validate_opaque_ref, validate_resource_ref, validate_sha256_prefixed, validate_timestamp_utc6,
    validate_timestamp_utc_seconds, validate_utf8_nfc,
)
from smart_ads.contracts.schemas import (
    CORE_SCHEMA_DESCRIPTORS, PURPOSE_REQUIRED_EFFECT_ROLES, AdmittedCollection, AnalyticsLandingRow,
    CallSide, CanonicalQueryContract, CollectionPurpose, CollectionRequest, CollectionResult,
    DateRange, EffectRole, FactKey, NormalizedCollectionFact, NormalizedProviderError,
    ProviderErrorCategory, PurposePrerequisiteLocators, ReconciliationRowKey, RetrievalContext,
    SemanticObservationProjection, TransportOutcome, UnsupportedDerivedCollectionFactError,
    compute_fact_projection_digest, compute_normalized_fact_set_digest, compute_schema_bundle_digest,
    project_collection_fact_to_landing_row, validate_source_metric_ref,
)
from smart_ads.contracts.seam import (
    CompatibilitySurfaceSpec, GitParentEdge, GitReleaseIdentity, LegacyBaselineIdentity,
    LegacySeamContract, LegacySeamRelease, SeamGitArtifactRef, SeamParityRecord,
    SurfaceParityComparison, WheelObjectLocator,
)
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken
from smart_ads.contracts.shadow_calendar import AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import (
    OperationalReadProofSet, ShadowAcceptanceRecord, ShadowModeActivationResult,
)
from smart_ads.contracts.stabilization import (
    MONITOR_HEARTBEAT_STATUSES, STABILIZATION_BUCKET_COUNT, STABILIZATION_HOUR_BUCKET_SCHEMA,
    STABILIZATION_HOUR_MICROS, STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA, STABILIZATION_REQUIRED_GAP_COUNT,
    STABILIZATION_SCHEMAS, STABILIZATION_SLO_DENOMINATOR, STABILIZATION_SLO_MAX_ERROR_RATE_PPM,
    STABILIZATION_WINDOW_MICROS, FlagRoutingObservation, MonitorHeartbeat, StabilizationHourBucket,
    StabilizationPeriodCompletionRecord, compute_stabilization_bucket_window,
    compute_stabilization_coverage_end_utc, is_error_rate_below_slo,
)

__all__ = [
    "ADR_DATA_DOMAIN_PREFIXES", "ADR_P1_DOMAIN_PREFIXES", "AcceptanceProfile", "AdmittedCollection",
    "AggregationSemantics", "AlgorithmProvenanceIdentity", "AnalyticsLandingRow", "ArtifactLocator",
    "AuthorizationConsumptionRecord", "AuthorizationReceipt", "AuthorizationReservationRecord", "BaseMetricDefinition",
    "BusinessCalendar", "CANONICAL_RESOURCE_REF_RE", "CLASSIFICATION_PLANES", "CORE_SCHEMA_DESCRIPTORS",
    "CUTOVER_EXECUTION_RESULT_SCHEMA", "CUTOVER_ROUTING_TARGET", "CUTOVER_TARGET_KEYS", "CUTOVER_TARGET_KIND",
    "CalculationStatus", "CallSide", "CanonicalQueryContract", "ClassifiedOperation", "ClosedValidationError",
    "CollectionPurpose", "CollectionRequest", "CollectionResult", "CompatibilitySurfaceSpec",
    "ConsumerDeploymentReadback", "ConsumerFeatureFlagContract", "CurrencyRule", "CutoverExecutionResult",
    "CutoverTarget", "DEPLOYMENT_CONFIG_EXECUTION_RESULT_SCHEMA", "DEPLOYMENT_RESULT_VERIFIED_STATUS",
    "DISQUALIFYING_EVIDENCE_SCHEMAS", "DailyAcceptanceToken", "DateRange", "DecompositionForkAdjudication",
    "DeploymentConfigExecutionResult", "DeploymentTarget", "EFFECTIVE_DEPLOYMENT_STATES", "EFFECT_ACTION_MATRIX",
    "EffectActionSpec", "EffectProof", "EffectRole", "EffectSubject", "EffectiveOperation", "ExecutionReceipt",
    "FactKey", "FeatureFlagAckRecord", "FeatureFlagReadbackRecord", "FlagRoutingObservation", "GATE4_CUTOVER_SCHEMAS",
    "GATE4_FRESHNESS_PROFILE_SCHEMA", "GATE4_MAXIMUM_AGE_SECONDS", "GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS",
    "GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS", "GATE4_VALID_UNTIL_DERIVATION_RULE",
    "GATE4_VERIFICATION_RECORD_SCHEMA", "GIT_ARTIFACT_PROVENANCE_SCHEMA", "Gate3CertificationFingerprintContract",
    "Gate3EvidencePacket", "Gate3FreshnessProfile", "Gate3ReferenceClientIdentity", "Gate3SelectionReceipt",
    "Gate4FreshnessProfile", "Gate4VerificationRecord", "GitArtifactProvenance", "GitParentEdge", "GitReleaseIdentity",
    "INCIDENT_ROLLBACK_ACTION", "INCIDENT_ROLLBACK_DAG_SLOT", "INCIDENT_ROLLBACK_RECEIPT_SCHEMA",
    "INCIDENT_ROLLBACK_RESULT_SCHEMA", "INCIDENT_ROLLBACK_SCHEMAS", "INCIDENT_ROLLBACK_TARGET_KEYS",
    "INCIDENT_ROLLBACK_TARGET_KIND", "IbviAdsDelegationContext", "IbviAdsDelegationContract", "InDoubtReason",
    "IncidentRollbackReceipt", "IncidentRollbackResult", "IncidentRollbackTarget", "LEGACY_DEPLOYMENT_READBACK_SCHEMA",
    "LEGACY_DEPLOYMENT_SCHEMAS", "LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA", "LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA",
    "LEGACY_SEAM_CONTRACT_SCHEMA", "LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA", "LIVE_CERTIFICATION_HEAD_SCHEMA",
    "LIVE_CERTIFICATION_TRANSITION_SCHEMA", "LegacyBaselineIdentity", "LegacyDeploymentReadback",
    "LegacyDeploymentStateSnapshot", "LegacyReadEndpointInventory", "LegacySeamContract", "LegacySeamRelease",
    "LegacySurfaceEnumerationContract", "MANDATORY_7A_NEGATIVE_CASES", "MANIFEST_PREREQUISITE_SLOTS",
    "MANIFEST_SCHEMAS", "MANIFEST_VALIDATION_RECORD_SCHEMA", "MAX_INT64", "MAX_JCS_SAFE_INT",
    "MIGRATION_COMPLETION_RECORD_SCHEMA", "MIGRATION_COMPLETION_SCHEMAS", "MIGRATION_MANIFEST_SCHEMA",
    "MIN_JCS_SAFE_INT", "MONITOR_HEARTBEAT_STATUSES", "ManifestPrerequisiteSlot", "ManifestValidationRecord",
    "MetricOrigin", "MigrationCompletionRecord", "MigrationManifest", "MonitorHeartbeat", "NegativeSecurityCase",
    "NegativeSecurityRun", "NegativeSecurityTestReport", "NormalizedCollectionFact", "NormalizedProviderError",
    "NumericStateRow", "OPERATION_IDENTITY_KEYS", "OperationalReadEvidence", "OperationalReadProofSet", "P1Integrity",
    "PERMITTED_SOURCE_ARTIFACT_TYPES", "PERMITTED_SOURCE_ARTIFACT_TYPE_SET", "PHASE1_BASE_METRICS", "PHASE1_DIMENSIONS",
    "PHASE1_METRIC_NAME_TO_REF", "PHASE1_METRIC_REF_TO_NAME", "PINNED_7A_NEGATIVE_SUITE_DIGEST", "PLANE_PRESERVE_WRITE",
    "PLANE_RETIRE_READ", "PRESERVED_WRITE_CLASSES", "PRESERVED_WRITE_CLASS_SET", "PRE_CUTOVER_EFFECT_SCHEMAS",
    "PROVIDER_PRESENCE_TO_UNKNOWN_REASON", "PURPOSE_REQUIRED_EFFECT_ROLES", "PresenceStatus", "PrestateFlagProbe",
    "PrestateHealthProbe", "ProviderCallTarget", "ProviderErrorCategory", "ProviderPresenceStatus",
    "PurposePrerequisiteLocators", "READINESS_ATTESTATION_PAYLOAD_SCHEMA", "READINESS_ATTESTATION_SCHEMA",
    "READINESS_ATTESTATION_SCHEMAS", "READINESS_ATTESTATION_TARGET_KEYS", "READINESS_ATTESTATION_TARGET_KIND",
    "RETIREMENT_ACTION", "RETIREMENT_BUCKET_COUNT", "RETIREMENT_DAG_SLOT", "RETIREMENT_EXECUTION_RESULT_SCHEMA",
    "RETIREMENT_HOUR_BUCKET_SCHEMA", "RETIREMENT_HOUR_MICROS", "RETIREMENT_MONITOR_HEARTBEAT_COUNT",
    "RETIREMENT_REQUIRED_GAP_COUNT", "RETIREMENT_SCHEMAS", "RETIREMENT_TARGET_KEYS", "RETIREMENT_TARGET_KIND",
    "RETIREMENT_VERIFICATION_RECORD_SCHEMA", "RETIREMENT_WINDOW_MICROS", "ROLLBACK_TARGET_SUBJECT_KEYS",
    "ROLLBACK_TARGET_SUBJECT_KIND", "ReadEntrypointSelector", "ReadinessAttestation", "ReadinessAttestationPayload",
    "ReadinessAttestationTarget", "ReconciliationRowKey", "ReservationReconciliationRecord", "ReservationStatus",
    "RetentionCasOperation", "RetentionReleaseProof", "RetentionReleaseResult", "RetentionReleaseTarget",
    "RetentionRoot", "RetentionRootAdmissionProof", "RetentionRootAdmissionResult", "RetentionRootAdmissionTarget",
    "RetentionRootSetCasReceipt", "RetentionRootSetCasRequestProjection", "RetentionRootSetHead",
    "RetiredReadCallObservation", "RetirementExecutionResult", "RetirementHourBucket", "RetirementTarget",
    "RetirementVerificationRecord", "RetrievalContext", "RollbackDrainRecord", "RollbackPrestateRecord",
    "RollbackQueryEntry", "RollbackQueryLog", "RollbackTestProtocol", "RollbackTestReceipt", "RollbackToggleEvent",
    "RollbackToggleResult", "SANDBOX_PROFILE_ID", "SANDBOX_RESOURCES_VERSION", "SNAPSHOT_ROOT_ARTIFACT_TYPES",
    "STABILIZATION_BUCKET_COUNT", "STABILIZATION_HOUR_BUCKET_SCHEMA", "STABILIZATION_HOUR_MICROS",
    "STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA", "STABILIZATION_REQUIRED_GAP_COUNT", "STABILIZATION_SCHEMAS",
    "STABILIZATION_SLO_DENOMINATOR", "STABILIZATION_SLO_MAX_ERROR_RATE_PPM", "STABILIZATION_WINDOW_MICROS",
    "SUPPLEMENTAL_DOMAIN_PREFIXES", "SandboxResourceLimits", "SandboxRuntimeReadback", "SandboxTermination",
    "SandboxUsageCounters", "SanitizedCandidateFactSet", "SeamGitArtifactRef", "SeamParityRecord",
    "SemanticObservationProjection", "ShadowAcceptanceRecord", "ShadowModeActivationResult",
    "SmartAdsLiveReadActivationReceipt", "StabilizationHourBucket", "StabilizationPeriodCompletionRecord",
    "SurfaceParityComparison", "TransportOutcome", "TripartiteCanonicalSide", "TripartiteConsumerSide",
    "TripartiteGitArtifactRef", "TripartiteLegacySide", "TripartiteTarget", "UnitType", "UnknownReason",
    "UnsupportedDerivedCollectionFactError", "ValueType", "WHEEL_BUILD_PROVENANCE_SCHEMA", "WeeklyAcceptanceToken",
    "WheelObjectLocator", "WorkloadIdentityExecutionResult", "WorkloadIdentityTarget", "canonicalize_jcs",
    "compute_capture_replay_digest", "compute_consumer_contract_digest", "compute_deployment_source_set_digest",
    "compute_effect_proof_set_digest", "compute_fact_projection_digest", "compute_gate4_valid_until_utc",
    "compute_git_blob_oid", "compute_legacy_read_write_disjointness_digest", "compute_legacy_static_source_set_digest",
    "compute_negative_run_execution_binding_digest", "compute_normalized_fact_set_digest",
    "compute_object_ref_set_digest", "compute_preserved_write_id_set_digest", "compute_resolved_graph_digest",
    "compute_retired_read_id_set_digest", "compute_retirement_bucket_window", "compute_retirement_coverage_end_utc",
    "compute_root_locator_set_digest", "compute_schema_bundle_digest", "compute_stabilization_bucket_window",
    "compute_stabilization_coverage_end_utc", "compute_tripartite_digest", "decode_strict_base64", "domain_jcs_sha256",
    "evaluate_breach_predicates", "is_error_rate_below_slo", "jcs_sha256", "loads_strict_json",
    "operation_identity_dict", "p1_content_digest", "p1_preimage", "p1_signing_message",
    "parse_brl_decimal_to_minor_units", "parse_effect_subject", "parse_iso_date", "parse_timestamp_utc_micros",
    "project_collection_fact_to_landing_row", "require_classification_matches_readback", "require_exact_keys",
    "require_mapping", "self_digest_jcs_sha256", "sort_artifact_locators", "sort_by_jcs_key", "sort_cell_object_refs",
    "sort_git_provenance_locators", "sort_utf8_strings", "validate_cell_object_ref", "validate_currency_iso4217",
    "validate_cutover_target_subject", "validate_deployment_subject", "validate_ed25519_key_id",
    "validate_envelope_timestamp_utc", "validate_hex40", "validate_incident_rollback_target_subject",
    "validate_iso_date", "validate_non_empty_str", "validate_numeric_state", "validate_opaque_ref",
    "validate_readiness_attestation_subject", "validate_resource_ref", "validate_retirement_target_subject",
    "validate_rollback_target_subject", "validate_sha256_prefixed", "validate_source_metric_ref",
    "validate_timestamp_utc6", "validate_timestamp_utc_seconds", "validate_utf8_nfc",
    "validate_workload_identity_subject", "verify_four_record_effect_proof", "verify_git_provenance_against_bytes",
    "verify_negative_security_report_against_profile",
]
