"""Closed terminal `migration_completion_record/v1` contract (S17 W2; ADR-0001 §§2, 11.3, 12.7; R4-1).

Pure contract layer. The record binds readiness, attestation, the cutover 4-record effect, the 336-hour
stabilization completion together with its pinned retention root-set head (R4-1), the retirement 4-record
effect, the unchanged legacy inventory and the 168-hour retirement record under one run. Cross-member
equalities (effect-proof member locators, inventory identity, chronology) belong to the verifier.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import ClassVar, Final

from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA, require_sha256
from smart_ads.contracts.effects import (
    AuthorizationConsumptionRecord,
    AuthorizationReceipt,
    AuthorizationReservationRecord,
    EffectProof,
    ExecutionReceipt,
    _strict_id,
    _verify_p1_integrity,
)
from smart_ads.contracts.gate4_cutover import CUTOVER_EXECUTION_RESULT_SCHEMA, _utc6_micros
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity
from smart_ads.contracts.retirement import (
    _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA,
    RETIREMENT_EXECUTION_RESULT_SCHEMA,
    RETIREMENT_VERIFICATION_RECORD_SCHEMA,
    _require_digest_pairs,
)
from smart_ads.contracts.rollback_protocol import CLOCK_ATTESTATION_SCHEMA
from smart_ads.contracts.stabilization import STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA, _StabilizationEnvelopeBase

MIGRATION_COMPLETION_RECORD_SCHEMA: Final[str] = "smart_ads/migration_completion_record/v1"
MIGRATION_COMPLETION_SCHEMAS: Final[tuple[str, ...]] = (MIGRATION_COMPLETION_RECORD_SCHEMA,)

# Sibling schema ids, pinned privately as strings (no import of the owning modules is needed).
_LEGACY_SEAM_RELEASE_SCHEMA: Final[str] = "smart_ads/legacy_seam_release/v1"
_MIGRATION_MANIFEST_SCHEMA: Final[str] = "smart_ads/migration_manifest/v1"
_MANIFEST_VALIDATION_RECORD_SCHEMA: Final[str] = "smart_ads/manifest_validation_record/v1"
_READINESS_ATTESTATION_SCHEMA: Final[str] = "smart_ads/readiness_attestation/v1"
_RETENTION_ROOT_SET_HEAD_SCHEMA: Final[str] = "smart_ads/retention_root_set_head/v1"


def _four_record_locator_types(prefix: str) -> dict[str, str]:
    """Typed `<prefix>_{authorization,reservation,execution,consumption}_locator` fields of one effect."""
    return {
        f"{prefix}_authorization_locator": AuthorizationReceipt.SCHEMA,
        f"{prefix}_reservation_locator": AuthorizationReservationRecord.SCHEMA,
        f"{prefix}_execution_locator": ExecutionReceipt.SCHEMA,
        f"{prefix}_consumption_locator": AuthorizationConsumptionRecord.SCHEMA,
        f"{prefix}_effect_proof_locator": EffectProof.SCHEMA,
    }


_COMPLETION_LOCATOR_TYPES: Final[Mapping[str, str | None]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "legacy_seam_release_locator": _LEGACY_SEAM_RELEASE_SCHEMA,
    "readiness_manifest_locator": _MIGRATION_MANIFEST_SCHEMA,
    "manifest_validation_record_locator": _MANIFEST_VALIDATION_RECORD_SCHEMA,
    "readiness_attestation_locator": _READINESS_ATTESTATION_SCHEMA,
    "readiness_attestation_effect_proof_locator": EffectProof.SCHEMA,
    **_four_record_locator_types("cutover"),
    "cutover_execution_result_locator": CUTOVER_EXECUTION_RESULT_SCHEMA,
    "stabilization_period_completion_record_locator": STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA,
    "stabilization_retention_root_set_head_locator": _RETENTION_ROOT_SET_HEAD_SCHEMA,
    **_four_record_locator_types("retirement"),
    "retirement_execution_result_locator": RETIREMENT_EXECUTION_RESULT_SCHEMA,
    "legacy_read_endpoint_inventory_locator": _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA,
    "retirement_verification_record_locator": RETIREMENT_VERIFICATION_RECORD_SCHEMA,
    "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
})
# Every `(locator, digest)` pair except `readiness_manifest_digest`, the canonical manifest identity
# (`manifest.integrity.content_digest`, B3), which is format-checked only.
_COMPLETION_PAIRS: Final[tuple[tuple[str, str, str], ...]] = (
    ("legacy_seam_release_locator", "legacy_seam_release_digest", _LEGACY_SEAM_RELEASE_SCHEMA),
    ("readiness_attestation_locator", "readiness_attestation_digest", _READINESS_ATTESTATION_SCHEMA),
    ("cutover_execution_result_locator", "cutover_execution_result_digest", CUTOVER_EXECUTION_RESULT_SCHEMA),
    ("stabilization_period_completion_record_locator", "stabilization_period_completion_record_digest",
     STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA),
    ("stabilization_retention_root_set_head_locator", "stabilization_retention_root_set_head_digest",
     _RETENTION_ROOT_SET_HEAD_SCHEMA),
    ("retirement_execution_result_locator", "retirement_execution_result_digest", RETIREMENT_EXECUTION_RESULT_SCHEMA),
    ("legacy_read_endpoint_inventory_locator", "legacy_read_endpoint_inventory_digest",
     _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA),
    ("retirement_verification_record_locator", "retirement_verification_record_digest",
     RETIREMENT_VERIFICATION_RECORD_SCHEMA),
)


@dataclass(frozen=True, slots=True)
class MigrationCompletionRecord(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/migration_completion_record/v1` (35 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = MIGRATION_COMPLETION_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema completion_id migration_run_context_locator legacy_seam_release_locator legacy_seam_release_digest"
        " readiness_manifest_locator readiness_manifest_digest manifest_validation_record_locator"
        " readiness_attestation_locator readiness_attestation_digest readiness_attestation_effect_proof_locator"
        " cutover_authorization_locator cutover_reservation_locator cutover_execution_locator"
        " cutover_consumption_locator cutover_effect_proof_locator cutover_execution_result_locator"
        " cutover_execution_result_digest stabilization_period_completion_record_locator"
        " stabilization_period_completion_record_digest stabilization_retention_root_set_head_locator"
        " stabilization_retention_root_set_head_digest retirement_authorization_locator"
        " retirement_reservation_locator retirement_execution_locator retirement_consumption_locator"
        " retirement_effect_proof_locator retirement_execution_result_locator retirement_execution_result_digest"
        " legacy_read_endpoint_inventory_locator legacy_read_endpoint_inventory_digest"
        " retirement_verification_record_locator retirement_verification_record_digest completed_at_utc"
        " clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "migration_completion_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = _COMPLETION_LOCATOR_TYPES

    completion_id: str
    migration_run_context_locator: ArtifactLocator
    legacy_seam_release_locator: ArtifactLocator
    legacy_seam_release_digest: str
    readiness_manifest_locator: ArtifactLocator
    readiness_manifest_digest: str
    manifest_validation_record_locator: ArtifactLocator
    readiness_attestation_locator: ArtifactLocator
    readiness_attestation_digest: str
    readiness_attestation_effect_proof_locator: ArtifactLocator
    cutover_authorization_locator: ArtifactLocator
    cutover_reservation_locator: ArtifactLocator
    cutover_execution_locator: ArtifactLocator
    cutover_consumption_locator: ArtifactLocator
    cutover_effect_proof_locator: ArtifactLocator
    cutover_execution_result_locator: ArtifactLocator
    cutover_execution_result_digest: str
    stabilization_period_completion_record_locator: ArtifactLocator
    stabilization_period_completion_record_digest: str
    stabilization_retention_root_set_head_locator: ArtifactLocator
    stabilization_retention_root_set_head_digest: str
    retirement_authorization_locator: ArtifactLocator
    retirement_reservation_locator: ArtifactLocator
    retirement_execution_locator: ArtifactLocator
    retirement_consumption_locator: ArtifactLocator
    retirement_effect_proof_locator: ArtifactLocator
    retirement_execution_result_locator: ArtifactLocator
    retirement_execution_result_digest: str
    legacy_read_endpoint_inventory_locator: ArtifactLocator
    legacy_read_endpoint_inventory_digest: str
    retirement_verification_record_locator: ArtifactLocator
    retirement_verification_record_digest: str
    completed_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        _strict_id(self.completion_id, field_name=f"{lbl}.completion_id")
        require_sha256(self.readiness_manifest_digest, field_name=f"{lbl}.readiness_manifest_digest")
        _require_digest_pairs(self, _COMPLETION_PAIRS, label=lbl)
        _utc6_micros(self.completed_at_utc, field_name=f"{lbl}.completed_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)


__all__ = [
    "MIGRATION_COMPLETION_RECORD_SCHEMA",
    "MIGRATION_COMPLETION_SCHEMAS",
    "MigrationCompletionRecord",
]
