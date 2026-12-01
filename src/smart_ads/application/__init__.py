"""Fail-closed admission, U x M completeness, collection, deterministic curation, and global catalog CAS."""
from __future__ import annotations

from smart_ads.application.admission import (
    AdmissionError,
    AdmittedCollectionBundle,
    admit_collection,
)
from smart_ads.application.collection import (
    FixtureCollectionEvaluation,
    LiveCallExecutionOutcome,
    PurposeEntrypointMismatchError,
    collect,
    evaluate_fixture_collection,
    execute_admitted_call,
)
from smart_ads.application.completeness import (
    CompletenessEvaluation,
    CompletenessStatus,
    build_expected_fact_universe,
    recompute_collection_completeness,
)
from smart_ads.application.conductor import (
    CONDUCTOR_RUN_OUTCOME_SCHEMA,
    ConductorRunInput,
    ConductorRunOutcome,
    conduct_offline_run,
)
from smart_ads.application.consumer_verification import (
    verify_consumer_deployment_readback,
    verify_consumer_feature_flag_contract,
    verify_ibvi_ads_delegation_contract,
    verify_tripartite_target,
)
from smart_ads.application.curation_pipeline import (
    GlobalDatasetCatalogService,
    build_sanitized_candidate_fact_set,
    materialize_parquet_generation,
    publish_dataset_snapshot,
    replay_curated_partition_rows,
    verify_algorithm_provenance_identity,
    verify_curation_execution,
    verify_dataset_catalog_cut_receipt,
    verify_dataset_snapshot,
    verify_generation_manifest,
    verify_operational_read_evidence,
    verify_sanitized_candidate_fact_set,
)
from smart_ads.application.duckdb_execution import (
    execute_analysis_replay_bundle,
    execute_certified_report,
)
from smart_ads.application.gate3_verification import (
    VerifiedGate3SelectionChain,
    verify_clock_monotonicity,
    verify_gate3_selection_chain,
)
from smart_ads.application.mcp_read_handler import (
    McpVerifiedReadIndex,
    VerifiedStoreMcpReadHandler,
    load_verified_snapshot_rows,
)
from smart_ads.application.non_pr4_effect_verification import (
    verify_non_pr4_four_record_effect_proof,
)
from smart_ads.application.predecessor_validators import (
    PREDECESSOR_P1_DOMAIN_PREFIXES,
    verify_git_commit_parent_chain,
    verify_stored_canonical_build_chain,
    verify_stored_decomposition_tip,
    verify_stored_deployment_config_result,
    verify_stored_legacy_merge_evidence,
    verify_stored_migration_run_context,
)
from smart_ads.application.reconciliation_and_fork_verification import (
    VerifiedForkAdjudication,
    VerifiedLiveReadActivation,
    VerifiedReservationReconciliation,
    verify_decomposition_fork_adjudication,
    verify_live_read_activation_receipt,
    verify_reservation_reconciliation,
)
from smart_ads.application.retention_service import (
    ReachabilityClosure,
    RetentionRootSetService,
    WheelObjectLocator,
    build_retention_root,
    compute_retention_reachability_graph,
    head_pinned_object_refs,
    verify_retention_release_proof,
    verify_retention_root,
    verify_retention_root_admission_proof,
)
from smart_ads.application.seam_parity import (
    build_seam_parity_record,
    verify_legacy_seam_contract,
    verify_legacy_seam_release,
    verify_seam_parity_record,
)
from smart_ads.application.shadow_acceptance_verification import (
    VerifiedAcceptanceChain,
    VerifiedShadowModeActivation,
    verify_daily_acceptance_chain,
    verify_shadow_mode_activation_result,
    verify_weekly_acceptance_chain,
)
from smart_ads.application.shadow_proof_verification import (
    VerifiedOperationalReadProofSet,
    VerifiedShadowAcceptanceRecord,
    verify_operational_read_proof_set,
    verify_shadow_acceptance_record,
)

__all__ = [
    "AdmissionError",
    "AdmittedCollectionBundle",
    "CONDUCTOR_RUN_OUTCOME_SCHEMA",
    "CompletenessEvaluation",
    "CompletenessStatus",
    "ConductorRunInput",
    "ConductorRunOutcome",
    "FixtureCollectionEvaluation",
    "GlobalDatasetCatalogService",
    "LiveCallExecutionOutcome",
    "McpVerifiedReadIndex",
    "PREDECESSOR_P1_DOMAIN_PREFIXES",
    "PurposeEntrypointMismatchError",
    "ReachabilityClosure",
    "RetentionRootSetService",
    "VerifiedAcceptanceChain",
    "VerifiedForkAdjudication",
    "VerifiedGate3SelectionChain",
    "VerifiedLiveReadActivation",
    "VerifiedOperationalReadProofSet",
    "VerifiedReservationReconciliation",
    "VerifiedShadowAcceptanceRecord",
    "VerifiedShadowModeActivation",
    "VerifiedStoreMcpReadHandler",
    "WheelObjectLocator",
    "admit_collection",
    "build_expected_fact_universe",
    "build_retention_root",
    "build_sanitized_candidate_fact_set",
    "build_seam_parity_record",
    "collect",
    "compute_retention_reachability_graph",
    "conduct_offline_run",
    "evaluate_fixture_collection",
    "execute_admitted_call",
    "execute_analysis_replay_bundle",
    "execute_certified_report",
    "head_pinned_object_refs",
    "load_verified_snapshot_rows",
    "materialize_parquet_generation",
    "publish_dataset_snapshot",
    "recompute_collection_completeness",
    "replay_curated_partition_rows",
    "verify_algorithm_provenance_identity",
    "verify_clock_monotonicity",
    "verify_consumer_deployment_readback",
    "verify_consumer_feature_flag_contract",
    "verify_curation_execution",
    "verify_daily_acceptance_chain",
    "verify_dataset_catalog_cut_receipt",
    "verify_dataset_snapshot",
    "verify_decomposition_fork_adjudication",
    "verify_gate3_selection_chain",
    "verify_generation_manifest",
    "verify_git_commit_parent_chain",
    "verify_ibvi_ads_delegation_contract",
    "verify_legacy_seam_contract",
    "verify_legacy_seam_release",
    "verify_live_read_activation_receipt",
    "verify_non_pr4_four_record_effect_proof",
    "verify_operational_read_evidence",
    "verify_operational_read_proof_set",
    "verify_reservation_reconciliation",
    "verify_retention_release_proof",
    "verify_retention_root",
    "verify_retention_root_admission_proof",
    "verify_sanitized_candidate_fact_set",
    "verify_seam_parity_record",
    "verify_shadow_acceptance_record",
    "verify_shadow_mode_activation_result",
    "verify_stored_canonical_build_chain",
    "verify_stored_decomposition_tip",
    "verify_stored_deployment_config_result",
    "verify_stored_legacy_merge_evidence",
    "verify_stored_migration_run_context",
    "verify_tripartite_target",
    "verify_weekly_acceptance_chain",
]
