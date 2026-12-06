"""Store-backed migration-manifest and manifest-validation verifiers (Subprojeto 15; ADR-0001 §12.5; Spec v3 §3.3)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from smart_ads.application.consumer_verification import verify_tripartite_target
from smart_ads.application.gate3_verification import authenticate_clock_attestation
from smart_ads.application.predecessor_validators import PREDECESSOR_P1_DOMAIN_PREFIXES, _load_verified_p1_dict, _load_verified_p1_model, _ts_us, verify_stored_decomposition_tip, verify_stored_migration_run_context
from smart_ads.application.readiness_manifest_slots import S15CheckContext, Verified7BPair, VerifiedLiveCertBundle, VerifiedPreCutoverEffect, make_s15_check_context, verify_delivery_mode_decision, verify_live_certification_head_chain, verify_slot_deployment_config, verify_slot_gate3_selection, verify_slot_workload_identity, verify_slots_7b_pair
from smart_ads.application.retention_service import _compute_reachability
from smart_ads.application.reconciliation_and_fork_verification import verify_live_read_activation_receipt
from smart_ads.application.rollback_drill_checks import authenticate_bound_clock, require_equal, same_locator
from smart_ads.application.rollback_verification import VerifiedRollbackTestReceipt, verify_rollback_test_receipt
from smart_ads.application.seam_parity import verify_seam_parity_record
from smart_ads.application.shadow_proof_verification import VerifiedShadowAcceptanceRecord, verify_shadow_acceptance_record
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, compute_tripartite_digest
from smart_ads.contracts.effects import _typed_locator
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, SUPPLEMENTAL_DOMAIN_PREFIXES, ArtifactLocator, canonicalize_jcs, domain_jcs_sha256, jcs_sha256, p1_content_digest
from smart_ads.contracts.readiness_manifest import ManifestValidationRecord, MigrationManifest, compute_effect_proof_set_digest, compute_resolved_graph_digest
from smart_ads.contracts.scalars import ClosedValidationError, validate_sha256_prefixed
from smart_ads.contracts.schemas import CORE_SCHEMA_DESCRIPTORS, AdmittedCollection, CanonicalQueryContract, CollectionResult, compute_schema_bundle_digest
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.contracts.shadow_proof_set import ShadowModeActivationResult
from smart_ads.domain.pipeboard_contract import PipeboardPhase1Contract
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort, ParquetLandingCodecPort

if TYPE_CHECKING:  # the reconciliation package imports the application layer: resolved lazily at call time
    from smart_ads.reconciliation.bundle_native import NativeToCanonicalAlgorithm

_MANIFEST: Final[str] = "migration_manifest"
_RECORD: Final[str] = "manifest_validation_record"
_MANIFEST_EFFECT_SLOTS: Final[tuple[str, ...]] = (
    "workload_identity_effect_proof", "deployment_config_effect_proof", "candidate_live_call_7b_effect_proof",
    "reference_live_call_7b_effect_proof", "shadow_mode_effect_proof", "rollback_test_effect_proof")
_DERIVED_FIELDS: Final[tuple[str, ...]] = ("resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest", "rollback_receipt_digest")
_7B: Final[str] = "certification_7b_record"
_PINNED_ONLY: Final[str] = "required when require_signed=True and allow_unpinned=False"
_CONTEXT_KEYS: Final[tuple[str, ...]] = ("store", "signature_verifier", "require_signed", "role_key_ids", "rollback_role_key_ids", "allow_unpinned", "shadow_operator_key_ids", "shadow_effect_key_ids", "expected_clock_key_id", "parquet_codec", "cert_7b_role_key_ids")


@dataclass(frozen=True, slots=True)
class ManifestReplayInputs:
    """Offline inputs for the S11–S12 replays and the 7B recomputation (M-3). Signed, pinned runs need an injected projector or
    ``cert_7b_algorithm_digests`` (``{"candidate": sha256, "reference": sha256}``) for the packaged one; profiles default to the store."""
    expected_active_decomposition_head_locator: ArtifactLocator
    wheel_boundary_report_locator: ArtifactLocator
    seam_raw_bytes: bytes
    conductor_raw_bytes: bytes
    routing_analyzer: Any
    adapter_raw_bytes: bytes | None = None
    feature_flag_raw_bytes: bytes | None = None
    seam_cases_by_surface: Mapping[str, Sequence[Any]] | None = None
    canonical_handler: Any = None
    legacy_projector: Any = None
    cert_7b_tolerance_profiles: Mapping[str, Mapping[str, Any]] | None = None
    cert_7b_project_native_request: NativeToCanonicalAlgorithm | None = None
    cert_7b_algorithm_digests: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class VerifiedMigrationManifest:
    """`migration_manifest/v1` whose 19 slots, live certification and derived digests were independently verified."""
    manifest: MigrationManifest
    manifest_locator: ArtifactLocator
    manifest_identity_digest: str
    run_context_locator: ArtifactLocator
    live_cert: VerifiedLiveCertBundle
    resolved_locator_set: tuple[ArtifactLocator, ...]
    resolved_graph_digest: str
    tripartite_equality_digest: str
    effect_proof_set_digest: str
    rollback_receipt_digest: str
    shadow_acceptance: VerifiedShadowAcceptanceRecord
    rollback_receipt: VerifiedRollbackTestReceipt
    max_prereq_ts_us: int
    generated_at_us: int
    deployment_config_result_locator: ArtifactLocator  # slot-8 verified `DeploymentConfigExecutionResult` (M-2)
    deployed_release_id: str
    runtime_binary_sha256: str


@dataclass(frozen=True, slots=True)
class VerifiedManifestValidation:
    """`manifest_validation_record/v1` bound to its re-verified manifest and authenticated validation clock."""
    record: ManifestValidationRecord
    record_locator: ArtifactLocator
    manifest: VerifiedMigrationManifest
    validated_at_us: int
    clock_lower_us: int
    clock_upper_us: int


@dataclass(frozen=True, slots=True)
class _SlotEvidence:
    shadow: VerifiedShadowAcceptanceRecord
    rollback: VerifiedRollbackTestReceipt
    times: tuple[tuple[str, int], ...]
    deployment: VerifiedPreCutoverEffect


def compute_profile_inventory_digest() -> str:
    """M4 profile inventory: ``jcs_sha256`` of the ``[schema, prefix]`` pairs of ``ADR_P1_DOMAIN_PREFIXES`` sorted by schema id."""
    return jcs_sha256([[schema, ADR_P1_DOMAIN_PREFIXES[schema]] for schema in sorted(ADR_P1_DOMAIN_PREFIXES)])


@dataclass(frozen=True, slots=True)
class ExpectedValidatorIdentity:
    """Pinned manifest-validator build identity (M4)."""
    binary_digest: str
    build_digest: str
    source_digest: str
    profile_inventory_digest: str

    def __post_init__(self) -> None:
        for name in ("binary_digest", "build_digest", "source_digest", "profile_inventory_digest"):
            validate_sha256_prefixed(getattr(self, name), field_name=f"expected_validator_identity.{name}")


_S16_ONLY_SCHEMAS: Final[frozenset[str]] = frozenset((
    "smart_ads/stabilization_hour_bucket/v1", "smart_ads/stabilization_period_completion_record/v1",
    "smart_ads/incident_rollback_result/v1", "smart_ads/incident_rollback_receipt/v1",
))


def allowed_inventory_digest_pairs() -> frozenset[tuple[str, str]]:
    """Return allowed `(schema_bundle_digest, profile_inventory_digest)` pairs (current S16 and historical S15)."""
    s15_schema = domain_jcs_sha256(SUPPLEMENTAL_DOMAIN_PREFIXES["schema_bundle"], [d for d in CORE_SCHEMA_DESCRIPTORS if d["schema_id"] not in _S16_ONLY_SCHEMAS])
    s15_prof = jcs_sha256([[s, ADR_P1_DOMAIN_PREFIXES[s]] for s in sorted(ADR_P1_DOMAIN_PREFIXES) if s not in _S16_ONLY_SCHEMAS])
    return frozenset({(compute_schema_bundle_digest(), compute_profile_inventory_digest()), (s15_schema, s15_prof)})


def check_validator_identity(record: Any, expected: ExpectedValidatorIdentity | None) -> None:
    """Schema bundle and profile inventory recomputed from the packaged contracts (or historical S15), plus optional build pin."""
    if (record.schema_bundle_digest, record.profile_inventory_digest) not in allowed_inventory_digest_pairs():
        raise ClosedValidationError(f"{_RECORD}: schema_bundle_digest/profile_inventory_digest pair mismatch")
    if expected is None:
        return
    if type(expected) is not ExpectedValidatorIdentity:
        raise ClosedValidationError("expected_validator_identity: expected ExpectedValidatorIdentity")
    for field, attr in (("validator_binary_digest", "binary_digest"), ("validator_build_digest", "build_digest"),
                        ("validator_source_digest", "source_digest"), ("profile_inventory_digest", "profile_inventory_digest")):
        require_equal(getattr(record, field), getattr(expected, attr), field_name=f"{_RECORD}.{field}")


@dataclass(frozen=True, slots=True)
class DerivedManifestDigests:
    """Verifier-recomputed closure and digests a `ManifestValidationRecord` must carry exactly."""
    resolved_locator_set: tuple[ArtifactLocator, ...]
    resolved_graph_digest: str
    tripartite_equality_digest: str
    effect_proof_set_digest: str
    rollback_receipt_digest: str


def compute_manifest_derived_digests(
    ctx: S15CheckContext, manifest: MigrationManifest, manifest_loc: object, *, operational_read_effect_proof_locators: Iterable[ArtifactLocator], conductor_blob_mode: str = "none",
) -> DerivedManifestDigests:
    """Transitive closure rooted at the manifest (every reachable P1 envelope re-verified) plus the M3 digests."""
    root = _typed_locator(manifest_loc, field_name="manifest_locator", expected_type=MigrationManifest.SCHEMA)
    closure = _compute_reachability((root,), store=ctx.store, parquet_codec=ctx.parquet_codec, require_signed=ctx.require_signed, conductor_blob_mode=conductor_blob_mode)
    resolved = tuple(closure.reachable_artifact_locators)
    if canonicalize_jcs(root.to_dict()) not in {canonicalize_jcs(loc.to_dict()) for loc in resolved}:
        raise ClosedValidationError("resolved_locator_set: must contain the manifest root")
    for idx, loc in enumerate(resolved if ctx.verifier is not None else ()):
        if loc.artifact_type in ADR_P1_DOMAIN_PREFIXES or loc.artifact_type in PREDECESSOR_P1_DOMAIN_PREFIXES:
            _load_verified_p1_dict(ctx.store, loc, expected_schema=loc.artifact_type, core_keys=None, signature_verifier=ctx.verifier,
                                   require_signed=ctx.require_signed, label=f"resolved_locator_set[{idx}]")
    target = manifest.tripartite_target
    tripartite = compute_tripartite_digest(legacy_side=target.legacy_side, canonical_side=target.canonical_side,
                                           consumer_side=target.consumer_side)
    require_equal(target.tripartite_digest, tripartite, field_name="migration_manifest.tripartite_target.tripartite_digest")
    effects = (*(manifest.slot_locator(name) for name in _MANIFEST_EFFECT_SLOTS), *operational_read_effect_proof_locators)
    return DerivedManifestDigests(resolved, compute_resolved_graph_digest(resolved), tripartite, compute_effect_proof_set_digest(effects),
                                  manifest.slot_locator("rollback_test_receipt").content_digest)


def _load_manifest(ctx: S15CheckContext, locator: object) -> tuple[MigrationManifest, ArtifactLocator, str]:
    """Typed signed load + `readiness_builder` pin; identity is ``p1_content_digest`` (== integrity digest, B3)."""
    manifest = ctx.model(locator, MigrationManifest, label=_MANIFEST)
    loc = manifest.locator()
    same_locator(loc, locator, field_name=f"{_MANIFEST}.locator")  # type: ignore[arg-type]
    ctx.require_signer(manifest, "readiness_builder", label=_MANIFEST)
    identity = p1_content_digest(manifest.to_dict())
    if manifest.integrity is not None and manifest.integrity.is_signed:
        require_equal(manifest.integrity.content_digest, identity, field_name=f"{_MANIFEST}.integrity.content_digest")
    return manifest, loc, identity


def _verify_seam_parity(ctx: S15CheckContext, manifest: MigrationManifest, release: LegacySeamRelease, replay: ManifestReplayInputs) -> int:
    """Slot 14: replayed when seam cases are supplied, else signed `PASS` record with exact release/manifest/wheel continuity."""
    loc, target = manifest.slot_locator("seam_parity"), manifest.tripartite_target
    if replay.seam_cases_by_surface is not None:
        record = verify_seam_parity_record(
            loc, expected_active_decomposition_head_locator=replay.expected_active_decomposition_head_locator,
            seam_raw_bytes=replay.seam_raw_bytes, cases_by_surface=replay.seam_cases_by_surface,
            canonical_handler=replay.canonical_handler, legacy_projector=replay.legacy_projector, store=ctx.store,
            signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    else:
        record = ctx.model(loc, SeamParityRecord, label="seam_parity_record")
    rel_loc = target.legacy_side.legacy_seam_release_locator
    for name, expected in (("migration_run_context_locator", manifest.migration_run_context_locator), ("legacy_seam_release_locator", rel_loc),
                           ("decomposition_manifest_locator", manifest.slot_locator("decomposition_manifest")),
                           ("decomposition_manifest_head_locator", release.decomposition_manifest_head_locator),
                           ("seam_contract_locator", release.seam_contract_locator),
                           ("wheel_build_provenance_locator", target.canonical_side.build_provenance_locator)):
        same_locator(getattr(record, name), expected, field_name=f"seam_parity_record.{name}")
    for name, value in (("legacy_seam_release_digest", rel_loc.content_digest), ("seam_contract_digest", release.seam_contract_digest),
                        ("wheel_digest", target.canonical_side.wheel_digest), ("parity_status", "PASS")):
        require_equal(getattr(record, name), value, field_name=f"seam_parity_record.{name}")
    return _ts_us(record.evaluated_at_utc, field_name="seam_parity_record.evaluated_at_utc")


def _verify_build_and_seam(ctx: S15CheckContext, manifest: MigrationManifest, replay: ManifestReplayInputs) -> tuple[LegacySeamRelease, int]:
    """Slots 1, 4, 5, 14: tripartite target (canonical build chain, 7A, GOV1), decomposition tip and seam parity."""
    if type(replay) is not ManifestReplayInputs:
        raise ClosedValidationError("replay: expected ManifestReplayInputs")
    target, slot, run, head = manifest.tripartite_target, manifest.slot_locator, manifest.migration_run_context_locator, \
        replay.expected_active_decomposition_head_locator
    sig: dict[str, Any] = {"signature_verifier": ctx.verifier, "require_signed": ctx.require_signed}
    verify_tripartite_target(
        target, expected_run_locator=run, expected_active_decomposition_head_locator=head,
        wheel_boundary_report_locator=replay.wheel_boundary_report_locator, certification_7a_locator=slot("certification_7a"),
        gov1_convergence_locator=slot("gov1_convergence"), seam_raw_bytes=replay.seam_raw_bytes,
        conductor_raw_bytes=replay.conductor_raw_bytes, routing_analyzer=replay.routing_analyzer, store=ctx.store,
        adapter_raw_bytes=replay.adapter_raw_bytes, feature_flag_raw_bytes=replay.feature_flag_raw_bytes, **sig)
    release = ctx.model(target.legacy_side.legacy_seam_release_locator, LegacySeamRelease, label="legacy_seam_release")
    same_locator(release.migration_run_context_locator, run, field_name="legacy_seam_release.migration_run_context_locator")
    same_locator(release.decomposition_manifest_locator, slot("decomposition_manifest"),
                 field_name=f"{_MANIFEST}.decomposition_manifest (legacy_seam_release.decomposition_manifest_locator)")
    verify_stored_decomposition_tip(
        ctx.store, head_locator=release.decomposition_manifest_head_locator, expected_active_head_locator=head,
        manifest_locator=slot("decomposition_manifest"), expected_manifest_digest=release.decomposition_manifest_digest, **sig)
    return release, _verify_seam_parity(ctx, manifest, release, replay)


def _verify_shadow_slots(
    ctx: S15CheckContext, manifest: MigrationManifest, live: VerifiedLiveCertBundle, clock: ClockAttestation | None, resolved: ResolvedLiveCertificationState | None,
) -> tuple[VerifiedShadowAcceptanceRecord, ConsumerDeploymentReadback]:
    """Slots 15–17: S13 acceptance + proof set, bound to the manifest slots, head, fingerprint, release and parity."""
    slot, lbl = manifest.slot_locator, "shadow_acceptance"
    verified = verify_shadow_acceptance_record(
        store=ctx.store, record_locator=slot(lbl), clock=clock, resolved_live_certification=resolved,
        require_live_certification_state=(ctx.require_signed and not ctx.allow_unpinned) or resolved is not None,
        current_live_certification_head_bytes=live.head_bytes,
        current_live_certification_head_locator=live.head_locator, expected_operator_key_ids=ctx.shadow_operator_key_ids,
        expected_effect_key_ids=ctx.shadow_effect_key_ids, signature_verifier=ctx.verifier, require_signed=ctx.require_signed,
        allow_unpinned=ctx.allow_unpinned)
    rec = verified.record
    for name, observed, expected in (
        ("record_locator", verified.record_locator, slot(lbl)), ("shadow_mode_effect_proof_locator", rec.shadow_mode_effect_proof_locator, slot("shadow_mode_effect_proof")),
        ("operational_read_proof_set_locator", rec.operational_read_proof_set_locator, slot("operational_read_proof_set")),
        ("proof_set.proof_set_locator", verified.proof_set.proof_set_locator, slot("operational_read_proof_set")),
        ("migration_run_context_locator", rec.migration_run_context_locator, manifest.migration_run_context_locator),
        ("live_certification_head_locator", rec.live_certification_head_locator, live.head_locator)):
        same_locator(observed, expected, field_name=f"{lbl}.{name}")
    require_equal(rec.live_certification_head_epoch, live.head_epoch, field_name=f"{lbl}.live_certification_head_epoch")
    require_equal(rec.certified_fingerprint_digest, live.certified_fingerprint_digest, field_name=f"{lbl}.certified_fingerprint_digest")
    activation = ctx.model(rec.shadow_mode_activation_result_locator, ShadowModeActivationResult, label="shadow_mode_activation")
    same_locator(activation.seam_parity_record_locator, slot("seam_parity"), field_name="shadow_mode_activation.seam_parity_record_locator")
    same_locator(activation.legacy_seam_release_locator, manifest.tripartite_target.legacy_side.legacy_seam_release_locator,
                 field_name="shadow_mode_activation.legacy_seam_release_locator")
    readback = ctx.model(activation.consumer_deployment_readback_locator, ConsumerDeploymentReadback, label="consumer_deployment_readback")
    return verified, readback


def _verify_rollback_slots(ctx: S15CheckContext, manifest: MigrationManifest, clock: ClockAttestation | None) -> VerifiedRollbackTestReceipt:
    """Slots 18–19: S14 rollback drill receipt whose toggle effect proof and acceptance are the manifest's own slots."""
    slot = manifest.slot_locator
    verified = verify_rollback_test_receipt(
        store=ctx.store, receipt_locator=slot("rollback_test_receipt"), clock=clock, expected_role_key_ids=ctx.rollback_role_key_ids,
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed, allow_unpinned=ctx.allow_unpinned,
        expected_clock_key_id=ctx.clock_key_id)
    receipt, lbl = verified.receipt, "rollback_test_receipt"
    for name, observed, expected in (
        ("receipt_locator", verified.receipt_locator, slot(lbl)),
        ("rollback_test_effect_proof_locator", receipt.rollback_test_effect_proof_locator, slot("rollback_test_effect_proof")),
        ("toggle_effect_proof_locator", verified.toggle_result_verified.effect_proof_locator, slot("rollback_test_effect_proof")),
        ("shadow_acceptance_locator", receipt.shadow_acceptance_locator, slot("shadow_acceptance")),
        ("migration_run_context_locator", receipt.migration_run_context_locator, manifest.migration_run_context_locator)):
        same_locator(observed, expected, field_name=f"{lbl}.{name}")
    return verified


def require_resolved_live_certification(ctx: S15CheckContext, resolved: object) -> None:
    """M-1: a signed, pinned verification must re-resolve the current live certification state."""
    if resolved is None and ctx.require_signed and not ctx.allow_unpinned:
        raise ClosedValidationError(f"resolved_live_certification: {_PINNED_ONLY}")


def _load_7b_evidence(ctx: S15CheckContext, record: Any, result_locs: tuple[ArtifactLocator, ArtifactLocator]) -> dict[str, Any]:
    """Signed contract, admissions and results; each result is read at its proof's action result and bound to its side (M-3/B1)."""
    cand_exec = record.candidate_execution
    evidence: dict[str, Any] = {"driver_contract": ctx.model(cand_exec.driver_contract_locator, PipeboardPhase1Contract, label=f"{_7B}.candidate_execution.driver_contract")}
    for side, execution, res_loc in (("candidate", cand_exec, result_locs[0]), ("reference", record.reference_execution, result_locs[1])):
        lbl, proj = f"{side}_live_call_7b_effect_proof.action_result", execution.native_request_projection
        if ctx.require_signed or (proj.integrity is not None and proj.integrity.is_signed):
            if proj.integrity is None or not proj.integrity.is_signed: raise ClosedValidationError(f"{_7B}.{side}.native_request_projection.integrity: signed integrity required")
            if ctx.verifier is not None: ctx.verifier.verify_p1_envelope_signature(envelope=proj.to_dict(), domain_prefix=ADR_P1_DOMAIN_PREFIXES[proj.SCHEMA], store=ctx.store)
            if ctx.cert_7b_role_key_ids is not None and proj.integrity.key_id != ctx.cert_7b_role_key_ids[f"{side}_execution"] and not (callable(hist := getattr(ctx.verifier, "is_authenticated_historical_role_key", None)) and hist(proj.integrity, f"{side}_execution")): raise ClosedValidationError(f"{_7B}.{side}.native_request_projection.integrity.key_id: signer mismatch")
        evidence[f"{side}_admission"] = ctx.model(execution.admitted_collection_locator, AdmittedCollection, label=f"{_7B}.{side}_admission")
        result = ctx.model(res_loc, CollectionResult, label=lbl)
        require_equal(result.call_side, side, field_name=f"{lbl}.call_side")
        same_locator(result.admitted_collection_locator, execution.admitted_collection_locator, field_name=f"{lbl}.admitted_collection_locator ({_7B}.{side}_execution collection result)")
        evidence[f"{side}_result"] = result
    return evidence

def _7b_tolerance_profiles(ctx: S15CheckContext, record: Any, supplied: object) -> dict[str, Mapping[str, Any]]:
    """Exactly one profile per metric the reconciliations name: store-resolved by locator, or supplied and re-verified."""
    from smart_ads.reconciliation.tolerance import ToleranceProfile
    named: dict[str, ArtifactLocator] = {}
    for item in record.fact_reconciliations:
        if named.setdefault(item.canonical_metric_ref, item.tolerance_profile_locator) != item.tolerance_profile_locator: raise ClosedValidationError(f"{_7B}.fact_reconciliations: two tolerance profiles for {item.canonical_metric_ref}")
    if supplied is None: return {metric: ctx.load_dict(loc, ToleranceProfile.SCHEMA, None, label=f"tolerance_profile[{metric}]") for metric, loc in named.items()}
    if not isinstance(supplied, Mapping): raise ClosedValidationError("replay.cert_7b_tolerance_profiles: expected mapping of metric -> profile")
    for metric, raw in supplied.items():
        profile = ToleranceProfile.from_dict(raw, require_signed=ctx.require_signed)
        _load_verified_p1_model(ctx.store, profile, ToleranceProfile, signature_verifier=ctx.verifier, require_signed=ctx.require_signed, label=f"replay.cert_7b_tolerance_profiles[{metric!r}]")
    return dict(supplied)


def _native_projector_from_evidence(evidence: Mapping[str, Any], alg_digests: Mapping[str, str] | None) -> NativeToCanonicalAlgorithm:
    """Packaged deterministic projector: native request + driver mappings + the side's admitted context, never the record's query."""
    if alg_digests is not None:
        if not isinstance(alg_digests, Mapping) or set(alg_digests) != {"candidate", "reference"}:
            raise ClosedValidationError("replay.cert_7b_algorithm_digests: expected exactly {'candidate', 'reference'}")
        for key in ("candidate", "reference"):
            validate_sha256_prefixed(alg_digests[key], field_name=f"replay.cert_7b_algorithm_digests[{key!r}]")
    native_to_canon = {src.split(".")[-1].split(":")[0]: canon for canon, src in evidence["driver_contract"].metric_source_mappings.items()}

    def project(projection: Any, digest: str) -> CanonicalQueryContract:
        side = "candidate" if projection.endpoint_version_ref.startswith("opaque-driver-contract:") else "reference"
        if alg_digests is not None:
            require_equal(digest, alg_digests[side], field_name=f"native_to_canonical_projection_algorithm_digest[{side}]")
        if missing := [m for m in projection.metrics if m not in native_to_canon]:
            raise ClosedValidationError(f"native_request_projection.metrics: unmapped native metrics {missing}")
        if projection.attribution_omission_state != "omitted":
            raise ClosedValidationError("native_request_projection.attribution_omission_state: expected 'omitted'")
        admission = evidence[f"{side}_admission"]
        admitted = admission.canonical_query_contract
        return CanonicalQueryContract(
            tenant_ref=admission.tenant_ref, binding_ref=admission.binding_ref, account_ref=admission.account_ref,
            resource_scope_ref=admission.resource_scope_ref, ad_platform_ref=admitted.ad_platform_ref, date_rule=admitted.date_rule,
            date_range=projection.date_range, reporting_timezone=admission.reporting_timezone, tzdb_version=admission.tzdb_version,
            resource_level=projection.resource_level, metric_semantic_refs=tuple(native_to_canon[m] for m in projection.metrics),
            requested_capabilities=admission.requested_capabilities, breakdowns=projection.breakdowns, currency=projection.currency,
            attribution_semantics="not_applicable_to_selected_metrics", pagination_semantics=projection.pagination,
            aggregation_semantics=admitted.aggregation_semantics)
    return project


def _verify_7b_recomputation(ctx: S15CheckContext, pair: Verified7BPair, cand_action_res_loc: ArtifactLocator,
                             ref_action_res_loc: ArtifactLocator, gate3_state: Any, replay: ManifestReplayInputs) -> None:
    """M-3/B1/M1: recompute the whole 7B record (results, universes, native requests, reconciliations) from evidence."""
    from smart_ads.reconciliation.bundle_common import Bundle7BDefectError
    from smart_ads.reconciliation.bundle_verify import verify_certification_7b_record
    injected, alg_digests = replay.cert_7b_project_native_request, replay.cert_7b_algorithm_digests
    if injected is None and alg_digests is None and ctx.require_signed and not ctx.allow_unpinned:
        raise ClosedValidationError(f"replay.cert_7b_project_native_request / cert_7b_algorithm_digests: {_PINNED_ONLY}")
    record = pair.record
    evidence = _load_7b_evidence(ctx, record, (cand_action_res_loc, ref_action_res_loc))
    profiles = _7b_tolerance_profiles(ctx, record, replay.cert_7b_tolerance_profiles)
    project = injected or _native_projector_from_evidence(evidence, alg_digests)
    try:
        verify_certification_7b_record(
            record, migration_run_context_locator=record.migration_run_context_locator, gate3_selection=gate3_state,
            gate3_certification_fingerprint=record.candidate_execution.gate3_certification_fingerprint, **evidence,
            candidate_effect_proof_locator=record.candidate_execution.effect_proof_locator, candidate_effect_result_locator=cand_action_res_loc,
            reference_effect_proof_locator=record.reference_execution.effect_proof_locator, reference_effect_result_locator=ref_action_res_loc,
            tolerance_profiles=profiles, project_native_request=project, require_signed=ctx.require_signed)
    except Bundle7BDefectError as exc:
        raise ClosedValidationError(str(exc)) from exc


def _check_resolved_7b(resolved: ResolvedLiveCertificationState | None, record: Any) -> None:
    """M-1: the resolved live certification names the certified 7B query, scope, driver and fingerprint members."""
    if resolved is None:
        return
    query, cand, fingerprint = record.canonical_query_contract, record.candidate_execution, record.candidate_execution.gate3_certification_fingerprint
    for name, expected in (("tenant_ref", query.tenant_ref), ("binding_ref", query.binding_ref), ("resource_scope_ref", query.resource_scope_ref),
                           ("canonical_query_digest", record.canonical_query_digest), ("driver_id", cand.driver_id),
                           ("driver_contract_digest", cand.driver_contract_digest), ("schema_bundle_digest", fingerprint.schema_bundle_digest),
                           ("resource_mapping_contract_digest", fingerprint.resource_mapping_contract_digest)):
        require_equal(getattr(resolved, name), expected, field_name=f"resolved_live_certification.{name} ({_7B})")


def _verify_certification_slots(
    ctx: S15CheckContext, manifest: MigrationManifest, replay: ManifestReplayInputs, resolved: ResolvedLiveCertificationState | None,
) -> tuple[Verified7BPair, Any, VerifiedLiveCertBundle]:
    """Slots 6, 9–13: signer-pinned PR4 7B pair, historical Gate-3 selection, 7B recomputation and the B1 head chain."""
    slot, run = manifest.slot_locator, manifest.migration_run_context_locator
    pair = verify_slots_7b_pair(ctx, expected_run=run, cand_proof_loc=slot("candidate_live_call_7b_effect_proof"),
                                ref_proof_loc=slot("reference_live_call_7b_effect_proof"), cert_7b_loc=slot("certification_7b"),
                                expected_gate3_loc=slot("gate3_selection"))
    gate3 = verify_slot_gate3_selection(ctx, slot("gate3_selection"), expected_run=run, expected_cert_7b=pair.fingerprint_digest,
                                        expected_fingerprint=pair.fingerprint_digest, cand_executed_us=pair.cand_executed_us,
                                        ref_executed_us=pair.ref_executed_us)
    _verify_7b_recomputation(ctx, pair, pair.cand_result_locator, pair.ref_result_locator, gate3.resolved_state, replay)
    live = verify_live_certification_head_chain(
        ctx, manifest.live_certification_head_locator, expected_run=run, expected_transition_loc=slot("live_certification_transition"),
        expected_certificate_loc=slot("live_certification_certificate"), expected_selection_loc=slot("gate3_selection"),
        expected_7b_loc=slot("certification_7b"), expected_fingerprint=pair.fingerprint_digest, resolved_state=resolved,
        expected_effect_proof_locs=(slot("candidate_live_call_7b_effect_proof"), slot("reference_live_call_7b_effect_proof")))
    _check_resolved_7b(resolved, pair.record)
    return pair, gate3, live


def _verify_slots(
    ctx: S15CheckContext, manifest: MigrationManifest, replay: ManifestReplayInputs, clock: ClockAttestation | None, resolved: ResolvedLiveCertificationState | None,
) -> tuple[VerifiedLiveCertBundle, _SlotEvidence]:
    """All 19 slots; returns the live-certification bundle and every prerequisite instant (M9)."""
    slot, run = manifest.slot_locator, manifest.migration_run_context_locator
    run_ctx = verify_stored_migration_run_context(ctx.store, run, signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    _, decided_us = verify_delivery_mode_decision(ctx, slot("delivery_mode_decision"), expected_run=run, run_ctx_dict=run_ctx)
    activation = verify_live_read_activation_receipt(
        store=ctx.store, activation_locator=slot("legacy_live_read_activation"), expected_run_context_locator=run,
        signature_verifier=ctx.verifier, require_signed=ctx.require_signed)
    _, parity_us = _verify_build_and_seam(ctx, manifest, replay)
    pair, gate3, live = _verify_certification_slots(ctx, manifest, replay, resolved)
    shadow, readback = _verify_shadow_slots(ctx, manifest, live, clock, resolved)
    wi = verify_slot_workload_identity(ctx, slot("workload_identity_effect_proof"), expected_run=run,
                                       expected_activation_loc=slot("legacy_live_read_activation"))
    consumer = manifest.tripartite_target.consumer_side
    dep = verify_slot_deployment_config(ctx, slot("deployment_config_effect_proof"), expected_run=run,
                                        expected_wi_proof_loc=slot("workload_identity_effect_proof"), expected_repo=consumer.repository,
                                        expected_commit_sha=consumer.commit_sha, expected_readback=readback)
    rollback = _verify_rollback_slots(ctx, manifest, clock)
    times = (
        ("delivery_mode_decision.decided_at_utc", decided_us),
        ("legacy_live_read_activation.issued_at_utc", _ts_us(activation.activation.issued_at_utc, field_name="activation.issued_at_utc")),
        ("seam_parity.evaluated_at_utc", parity_us), ("certification_7b", pair.cert_7b_ts_us),
        ("gate3_selection.revalidated_at_utc", _ts_us(gate3.resolved_state.revalidated_at_utc, field_name="gate3.revalidated_at_utc")),
        ("live_certification", live.latest_us), ("shadow_acceptance.accepted_at_utc", _ts_us(shadow.record.accepted_at_utc, field_name="accepted_at_utc")),
        ("workload_identity_effect_proof", wi.verified_us), ("deployment_config_effect_proof", dep.verified_us),
        ("rollback_test_receipt.completed_at_utc", _ts_us(rollback.receipt.completed_at_utc, field_name="rollback.completed_at_utc")),
    )
    return live, _SlotEvidence(shadow, rollback, times, dep)


def _verify_manifest_core(
    ctx: S15CheckContext, manifest_locator: object, replay: ManifestReplayInputs, clock: ClockAttestation | None, resolved: ResolvedLiveCertificationState | None,
) -> VerifiedMigrationManifest:
    manifest, loc, identity = _load_manifest(ctx, manifest_locator)
    live, evidence = _verify_slots(ctx, manifest, replay, clock, resolved)
    generated_us = _ts_us(manifest.generated_at_utc, field_name=f"{_MANIFEST}.generated_at_utc")
    name, latest = max(evidence.times, key=lambda item: item[1])
    if latest > generated_us:
        raise ClosedValidationError(f"{_MANIFEST}.generated_at_utc: precedes prerequisite {name} (M9)")
    if generated_us >= live.certificate_valid_until_us:
        raise ClosedValidationError(f"{_MANIFEST}.generated_at_utc: not before live_certification_certificate.valid_until_utc")
    effects = evidence.shadow.proof_set.operational_read_effect_proof_locators
    derived = compute_manifest_derived_digests(ctx, manifest, loc, operational_read_effect_proof_locators=effects)
    return VerifiedMigrationManifest(
        manifest, loc, identity, manifest.migration_run_context_locator, live, derived.resolved_locator_set,
        derived.resolved_graph_digest, derived.tripartite_equality_digest, derived.effect_proof_set_digest,
        derived.rollback_receipt_digest, evidence.shadow, evidence.rollback, latest, generated_us, evidence.deployment.result_locator,
        evidence.deployment.result.deployed_release_id, evidence.deployment.result.runtime_binary_sha256)


def _context(kw: Mapping[str, Any]) -> S15CheckContext:
    return make_s15_check_context(**{name: kw[name] for name in _CONTEXT_KEYS})


def verify_migration_manifest(
    *, store: CellObjectStorePort, manifest_locator: ArtifactLocator, replay: ManifestReplayInputs, clock: ClockAttestation | None = None,
    role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None,
    shadow_operator_key_ids: Mapping[str, str] | None = None, shadow_effect_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None, resolved_live_certification: ResolvedLiveCertificationState | None = None,
    parquet_codec: ParquetLandingCodecPort | None = None, cert_7b_role_key_ids: Mapping[str, str] | None = None,
) -> VerifiedMigrationManifest:
    """Verify all 19 slots, the B1 head chain, M3 digests and M9 chronology. ``clock`` bounds S13/S14 evidence, never the historical
    Gate-3 selection (M5); ``cert_7b_role_key_ids`` and ``resolved_live_certification`` are mandatory when signed and pinned (M-1/M-3)."""
    ctx = _context(locals())
    require_resolved_live_certification(ctx, resolved_live_certification)
    if clock is not None and type(clock) is not ClockAttestation:
        raise ClosedValidationError("clock: expected ClockAttestation or None")
    return _verify_manifest_core(ctx, manifest_locator, replay, clock, resolved_live_certification)


def _outer_upper(ctx: S15CheckContext, clock: object) -> int | None:
    if clock is None:
        return None
    current = authenticate_clock_attestation(clock, field_name="clock", store=ctx.store, signature_verifier=ctx.verifier,
                                             require_signed=ctx.require_signed)
    if ctx.clock_key_id is not None and (current.integrity is None or current.integrity.key_id != ctx.clock_key_id):
        raise ClosedValidationError("clock.integrity.key_id: does not match expected_clock_key_id")
    return current.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)[1]


def _check_record_bindings(record: ManifestValidationRecord, vm: VerifiedMigrationManifest) -> None:
    """B3 identity, observed head (B1) and exact recomputed M3 closure / digests."""
    same_locator(record.migration_run_context_locator, vm.run_context_locator, field_name=f"{_RECORD}.migration_run_context_locator")
    same_locator(record.manifest_locator, vm.manifest_locator, field_name=f"{_RECORD}.manifest_locator")
    require_equal(record.manifest_digest, vm.manifest_identity_digest, field_name=f"{_RECORD}.manifest_digest (manifest.integrity.content_digest)")
    same_locator(record.observed_live_certification_head_locator, vm.live_cert.head_locator,
                 field_name=f"{_RECORD}.observed_live_certification_head_locator")
    require_equal(record.observed_live_certification_head_epoch, vm.live_cert.head_epoch, field_name=f"{_RECORD}.observed_live_certification_head_epoch")
    require_equal(record.observed_live_certification_head_digest, vm.live_cert.head_digest,
                  field_name=f"{_RECORD}.observed_live_certification_head_digest")
    observed = [canonicalize_jcs(loc.to_dict()) for loc in record.resolved_locator_set]
    if observed != [canonicalize_jcs(loc.to_dict()) for loc in vm.resolved_locator_set]:
        raise ClosedValidationError(f"{_RECORD}.resolved_locator_set: differs from the recomputed manifest closure")
    for name in _DERIVED_FIELDS:
        require_equal(getattr(record, name), getattr(vm, name), field_name=f"{_RECORD}.{name}")


def verify_manifest_validation_record(
    *, store: CellObjectStorePort, validation_record_locator: ArtifactLocator, replay: ManifestReplayInputs,
    expected_validator_identity: ExpectedValidatorIdentity | None = None, clock: ClockAttestation | None = None,
    role_key_ids: Mapping[str, str] | None = None, rollback_role_key_ids: Mapping[str, str] | None = None,
    shadow_operator_key_ids: Mapping[str, str] | None = None, shadow_effect_key_ids: Mapping[str, str] | None = None,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True, allow_unpinned: bool = False,
    expected_clock_key_id: str | None = None, resolved_live_certification: ResolvedLiveCertificationState | None = None,
    parquet_codec: ParquetLandingCodecPort | None = None, cert_7b_role_key_ids: Mapping[str, str] | None = None,
) -> VerifiedManifestValidation:
    """Verify the record (B3/M3/M4/M9) and its manifest at the validation clock; ``expected_validator_identity`` pinned when signed."""
    ctx = _context(locals())
    require_resolved_live_certification(ctx, resolved_live_certification)
    if expected_validator_identity is None and ctx.require_signed and not ctx.allow_unpinned:
        raise ClosedValidationError(f"expected_validator_identity: {_PINNED_ONLY}")
    upper = _outer_upper(ctx, clock)
    record = ctx.model(validation_record_locator, ManifestValidationRecord, label=_RECORD)
    ctx.require_signer(record, "readiness_validator", label=_RECORD)
    bound = authenticate_bound_clock(ctx, record.clock_attestation_locator, record.validated_at_utc, label=_RECORD)  # type: ignore[arg-type]
    if upper is not None and bound.timestamp_us > upper:
        raise ClosedValidationError(f"{_RECORD}.validated_at_utc: later than the caller clock upper bound")
    vm = _verify_manifest_core(ctx, record.manifest_locator, replay, bound.clock, resolved_live_certification)
    _check_record_bindings(record, vm)
    check_validator_identity(record, expected_validator_identity)
    if vm.generated_at_us > bound.timestamp_us:
        raise ClosedValidationError(f"{_RECORD}.validated_at_utc: precedes migration_manifest.generated_at_utc (M9)")
    require_equal(record.validation_status, "PASS", field_name=f"{_RECORD}.validation_status")
    return VerifiedManifestValidation(record, record.locator(), vm, bound.timestamp_us, bound.lower_us, bound.upper_us)


__all__ = [
    "DerivedManifestDigests", "ExpectedValidatorIdentity", "ManifestReplayInputs", "VerifiedManifestValidation", "VerifiedMigrationManifest",
    "allowed_inventory_digest_pairs", "check_validator_identity", "compute_manifest_derived_digests", "compute_profile_inventory_digest",
    "require_resolved_live_certification", "verify_manifest_validation_record", "verify_migration_manifest"]
