"""Store-backed verifier for terminal `migration_completion_record/v1` (S17 W8; ADR-0001 §§2, 11.3, 12.7; R4-1)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from smart_ads.application.legacy_surface_verification import (
    S17StrictProfile,
    VerifiedLegacyReadEndpointInventory,
)
from smart_ads.application.predecessor_validators import _ts_us
from smart_ads.application.retirement_verification import (
    VerifiedRetirementEffect,
    VerifiedRetirementVerification,
    verify_retirement_verification_record,
)
from smart_ads.application.rollback_drill_checks import (
    BoundClock,
    authenticate_bound_clock,
    require_equal,
    same_locator,
)
from smart_ads.application.stabilization_verification import VerifiedStabilizationCompletion
from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
    _typed_locator,
)
from smart_ads.contracts.gate4_cutover import (
    CUTOVER_EXECUTION_RESULT_SCHEMA,
    CutoverExecutionResult,
    CutoverTarget,
    validate_cutover_target_subject,
)
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.migration_completion import MigrationCompletionRecord
from smart_ads.contracts.scalars import ClosedValidationError, require_mapping

_LABEL: Final[str] = "migration_completion_record"
_CUTOVER_ACTION: Final[str] = "cutover_execution"
_CUTOVER_DAG_SLOT: Final[str] = "cutover_effect_proof"

_CUTOVER_QUARTET_LINKS: Final[tuple[tuple[str, str, str], ...]] = (
    ("cutover_authorization_locator", "authorization_locator", AuthorizationReceipt.SCHEMA),
    ("cutover_reservation_locator", "reservation_locator", AuthorizationReservationRecord.SCHEMA),
    ("cutover_execution_locator", "execution_locator", ExecutionReceipt.SCHEMA),
    ("cutover_consumption_locator", "consumption_locator", AuthorizationConsumptionRecord.SCHEMA),
)
_RETIREMENT_QUARTET_LINKS: Final[tuple[tuple[str, str, str, str], ...]] = (
    ("retirement_authorization_locator", "authorization", "authorization_locator", AuthorizationReceipt.SCHEMA),
    ("retirement_reservation_locator", "reservation", "reservation_locator", AuthorizationReservationRecord.SCHEMA),
    ("retirement_execution_locator", "execution", "execution_locator", ExecutionReceipt.SCHEMA),
    ("retirement_consumption_locator", "consumption", "consumption_locator", AuthorizationConsumptionRecord.SCHEMA),
)


@dataclass(frozen=True, slots=True)
class VerifiedMigrationCompletion:
    """Verified terminal `migration_completion_record/v1` bound transitively across S15/S16/S17."""

    record: MigrationCompletionRecord
    record_locator: ArtifactLocator
    retirement_verification: VerifiedRetirementVerification
    stabilization: VerifiedStabilizationCompletion
    supersession_active: bool
    clock_lower_us: int
    clock_upper_us: int


def _record_locator(record: Any, schema: str, *, field_name: str) -> ArtifactLocator:
    if isinstance(record, Mapping):
        return ArtifactLocator.for_canonical_bytes(schema, canonicalize_jcs(dict(record)))
    locator_fn = getattr(record, "locator", None)
    if callable(locator_fn):
        return _typed_locator(locator_fn(), field_name=field_name, expected_type=schema)
    raise ClosedValidationError(f"{field_name}: expected P1 model or mapping")


def _effect_proof_link(proof: Any, key: str, schema: str, *, field_name: str) -> ArtifactLocator:
    raw = proof[key] if isinstance(proof, Mapping) else getattr(proof, key, None)
    if type(raw) is ArtifactLocator:
        return _typed_locator(raw, field_name=field_name, expected_type=schema)
    return ArtifactLocator.from_dict(raw, expected_type=schema)


def _check_cutover_target_parity(record: MigrationCompletionRecord, target: CutoverTarget) -> None:
    for rec_attr, target_attr in (
        ("migration_run_context_locator", "migration_run_context_locator"),
        ("readiness_manifest_locator", "manifest_locator"),
        ("manifest_validation_record_locator", "manifest_validation_record_locator"),
        ("readiness_attestation_locator", "readiness_attestation_locator"),
        ("readiness_attestation_effect_proof_locator", "readiness_attestation_effect_proof_locator"),
        ("legacy_seam_release_locator", "legacy_seam_release_locator"),
    ):
        same_locator(getattr(record, rec_attr), getattr(target, target_attr), field_name=f"{_LABEL}.{rec_attr}")
    for rec_attr, target_attr in (
        ("readiness_manifest_digest", "manifest_digest"),
        ("readiness_attestation_digest", "readiness_attestation_digest"),
        ("legacy_seam_release_digest", "legacy_seam_release_digest"),
    ):
        require_equal(getattr(record, rec_attr), getattr(target, target_attr), field_name=f"{_LABEL}.{rec_attr}")


def _check_cutover_bindings(
    profile: S17StrictProfile,
    record: MigrationCompletionRecord,
    cut_res: CutoverExecutionResult,
    cut_loc: ArtifactLocator,
    cut_proof_loc: ArtifactLocator,
) -> None:
    s16_ctx = profile.s16_ctx()
    cut_ef = profile.load_dict(
        cut_proof_loc, EffectProof.SCHEMA, EffectProof.CORE_KEYS, label=f"{_LABEL}.cutover_effect_proof"
    )
    s16_ctx.require_dict_signer(cut_ef, "readiness_builder", label=f"{_LABEL}.cutover_effect_proof")
    require_equal(cut_ef["action"], _CUTOVER_ACTION, field_name=f"{_LABEL}.cutover_effect_proof.action")
    require_equal(cut_ef["dag_slot"], _CUTOVER_DAG_SLOT, field_name=f"{_LABEL}.cutover_effect_proof.dag_slot")
    same_locator(
        ArtifactLocator.from_dict(cut_ef["migration_run_context_locator"], expected_type=RUN_CONTEXT_SCHEMA),
        record.migration_run_context_locator,
        field_name=f"{_LABEL}.cutover_effect_proof.migration_run_context_locator",
    )
    same_locator(
        ArtifactLocator.from_dict(cut_ef["action_result_locator"], expected_type=CUTOVER_EXECUTION_RESULT_SCHEMA),
        cut_loc,
        field_name=f"{_LABEL}.cutover_effect_proof.action_result_locator",
    )
    same_locator(record.cutover_effect_proof_locator, cut_proof_loc, field_name=f"{_LABEL}.cutover_effect_proof_locator")
    same_locator(
        record.cutover_execution_result_locator, cut_loc, field_name=f"{_LABEL}.cutover_execution_result_locator"
    )
    require_equal(
        record.cutover_execution_result_digest,
        cut_loc.content_digest,
        field_name=f"{_LABEL}.cutover_execution_result_digest",
    )
    for rec_attr, proof_key, schema in _CUTOVER_QUARTET_LINKS:
        link = _effect_proof_link(cut_ef, proof_key, schema, field_name=f"{_LABEL}.{rec_attr}")
        same_locator(getattr(record, rec_attr), link, field_name=f"{_LABEL}.{rec_attr}")
    cut_auth_loc = _effect_proof_link(
        cut_ef, "authorization_locator", AuthorizationReceipt.SCHEMA, field_name=f"{_LABEL}.cutover_authorization_locator"
    )
    cut_auth = profile.load_dict(
        cut_auth_loc, AuthorizationReceipt.SCHEMA, AuthorizationReceipt.CORE_KEYS, label=f"{_LABEL}.cutover_authorization"
    )
    s16_ctx.require_dict_signer(cut_auth, "cutover_authorizer", label=f"{_LABEL}.cutover_authorization")
    target = validate_cutover_target_subject(
        require_mapping(cut_auth["subject"], label=f"{_LABEL}.cutover_authorization.subject"), cut_res
    )
    _check_cutover_target_parity(record, target)


def _check_retirement_and_seam_bindings(
    profile: S17StrictProfile,
    record: MigrationCompletionRecord,
    ret_ver: VerifiedRetirementVerification,
    eff: VerifiedRetirementEffect,
    stab: VerifiedStabilizationCompletion,
    inv: VerifiedLegacyReadEndpointInventory,
) -> None:
    seam_loc = inv.seam_release.locator()
    for field_name, obs, exp in (
        ("migration_run_context_locator", record.migration_run_context_locator, inv.inventory.migration_run_context_locator),
        ("stabilization.migration_run_context_locator", inv.inventory.migration_run_context_locator, stab.record.migration_run_context_locator),
        ("retirement.migration_run_context_locator", record.migration_run_context_locator, ret_ver.record.migration_run_context_locator),
        ("legacy_seam_release_locator", record.legacy_seam_release_locator, inv.inventory.legacy_seam_release_locator),
        ("legacy_seam_release_locator", record.legacy_seam_release_locator, seam_loc),
        ("stabilization_period_completion_record_locator", record.stabilization_period_completion_record_locator, stab.record_locator),
        ("stabilization_retention_root_set_head_locator", record.stabilization_retention_root_set_head_locator, profile.stabilization_retention_root_set_head_locator),
        ("retirement_effect_proof_locator", record.retirement_effect_proof_locator, eff.effect_proof_locator),
        ("retirement_execution_result_locator", record.retirement_execution_result_locator, eff.result_locator),
        ("legacy_read_endpoint_inventory_locator", record.legacy_read_endpoint_inventory_locator, inv.inventory_locator),
        ("retirement_verification_record_locator", record.retirement_verification_record_locator, ret_ver.record_locator),
    ):
        same_locator(obs, exp, field_name=f"{_LABEL}.{field_name}")
    for dig_attr, target_loc in (
        ("legacy_seam_release_digest", seam_loc),
        ("stabilization_period_completion_record_digest", stab.record_locator),
        ("stabilization_retention_root_set_head_digest", profile.stabilization_retention_root_set_head_locator),
        ("retirement_execution_result_digest", eff.result_locator),
        ("legacy_read_endpoint_inventory_digest", inv.inventory_locator),
        ("retirement_verification_record_digest", ret_ver.record_locator),
    ):
        require_equal(getattr(record, dig_attr), target_loc.content_digest, field_name=f"{_LABEL}.{dig_attr}")
    for rec_attr, eff_attr, proof_key, schema in _RETIREMENT_QUARTET_LINKS:
        rec_val = getattr(record, rec_attr)
        eff_obj_loc = _record_locator(getattr(eff, eff_attr), schema, field_name=f"{_LABEL}.{rec_attr}")
        same_locator(rec_val, eff_obj_loc, field_name=f"{_LABEL}.{rec_attr}")
        proof_link = _effect_proof_link(eff.effect_proof, proof_key, schema, field_name=f"{_LABEL}.{rec_attr}")
        same_locator(rec_val, proof_link, field_name=f"{_LABEL}.{rec_attr}")


def _load_completion_record(
    profile: S17StrictProfile,
    record_locator: ArtifactLocator,
) -> tuple[MigrationCompletionRecord, ArtifactLocator, BoundClock]:
    if type(profile) is not S17StrictProfile:
        raise ClosedValidationError("profile: expected S17StrictProfile")
    rec_loc = _typed_locator(
        record_locator, field_name="record_locator", expected_type=MigrationCompletionRecord.SCHEMA
    )
    record = profile.model(rec_loc, MigrationCompletionRecord, label=_LABEL)
    same_locator(record.locator(), rec_loc, field_name=f"{_LABEL}.locator")
    profile.require_s17_signer(record, "completion_authority", label=_LABEL)
    clk = authenticate_bound_clock(
        profile.s16_ctx(), record.clock_attestation_locator, record.completed_at_utc, label=_LABEL
    )
    same_locator(
        record.stabilization_retention_root_set_head_locator,
        profile.stabilization_retention_root_set_head_locator,
        field_name=f"{_LABEL}.stabilization_retention_root_set_head_locator",
    )
    require_equal(
        record.stabilization_retention_root_set_head_digest,
        profile.stabilization_retention_root_set_head_locator.content_digest,
        field_name=f"{_LABEL}.stabilization_retention_root_set_head_digest",
    )
    return record, rec_loc, clk


def verify_migration_completion_record(
    record_locator: ArtifactLocator,
    *,
    profile: S17StrictProfile,
) -> VerifiedMigrationCompletion:
    """Verify a signed `migration_completion_record/v1` and its full S15/S16/S17 predecessor chain."""
    record, rec_loc, clk = _load_completion_record(profile, record_locator)
    ret_ver = verify_retirement_verification_record(record.retirement_verification_record_locator, profile=profile)
    eff = ret_ver.effect
    stab = eff.stabilization
    _check_cutover_bindings(
        profile, record, stab.cutover_result, stab.cutover_result_locator, stab.cutover_effect_proof_locator
    )
    _check_retirement_and_seam_bindings(profile, record, ret_ver, eff, stab, eff.inventory)
    ret_completed_us = _ts_us(
        ret_ver.record.completed_at_utc, field_name="retirement_verification_record.completed_at_utc"
    )
    if clk.timestamp_us < ret_completed_us:
        raise ClosedValidationError(
            f"{_LABEL}.completed_at_utc: precedes retirement_verification_record.completed_at_utc"
        )
    return VerifiedMigrationCompletion(
        record=record,
        record_locator=rec_loc,
        retirement_verification=ret_ver,
        stabilization=stab,
        supersession_active=True,
        clock_lower_us=clk.lower_us,
        clock_upper_us=clk.upper_us,
    )


__all__ = [
    "VerifiedMigrationCompletion",
    "verify_migration_completion_record",
]
