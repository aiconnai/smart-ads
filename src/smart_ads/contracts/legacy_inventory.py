"""Closed legacy read-endpoint inventory with exhaustive disjoint classification (S17 Wave 1; ADR-0001 §§11.4, 12.7)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA, require_sha256
from smart_ads.contracts.effects import (
    _require_locator_digest_pair,
    _sorted_locator_tuple,
    _strict_id,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
    sort_artifact_locators,
)
from smart_ads.contracts.gate4_cutover import _utc6_micros
from smart_ads.contracts.jcs import (
    ADR_DATA_DOMAIN_PREFIXES,
    ADR_P1_DOMAIN_PREFIXES,
    ArtifactLocator,
    P1Integrity,
    canonicalize_jcs,
    domain_jcs_sha256,
)
from smart_ads.contracts.legacy_deployment import (
    GIT_ARTIFACT_PROVENANCE_SCHEMA,
    LEGACY_DEPLOYMENT_READBACK_SCHEMA,
    OPERATION_IDENTITY_KEYS,
    PERMITTED_SOURCE_ARTIFACT_TYPE_SET,
    EffectiveOperation,
    _parse_locator_list,
    _require_member,
    _reparse_records,
    _validate_operation_identity,
    operation_identity_dict,
)
from smart_ads.contracts.rollback_protocol import CLOCK_ATTESTATION_SCHEMA, sort_key_utf8, sorted_unique_ids
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, validate_hex40
from smart_ads.contracts.shadow_proof_set import LEGACY_SEAM_RELEASE_SCHEMA, _parse_locator
from smart_ads.contracts.stabilization import _StabilizationEnvelopeBase

LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA: Final[str] = "smart_ads/legacy_read_endpoint_inventory/v1"

# Closed preservation classes in ADR-0001 L2673-2675 order; every class must occur.
PRESERVED_WRITE_CLASSES: Final[tuple[str, ...]] = (
    "ibvi_ads",
    "campaign_budget_mutation",
    "customer_match",
    "capi",
    "commercial_funnel",
    "pinna_mutation",
    "service_account_disablement",
    "autonomous_controller",
)
PRESERVED_WRITE_CLASS_SET: Final[frozenset[str]] = frozenset(PRESERVED_WRITE_CLASSES)
PLANE_RETIRE_READ: Final[str] = "retire_read"
PLANE_PRESERVE_WRITE: Final[str] = "preserve_write"
CLASSIFICATION_PLANES: Final[frozenset[str]] = frozenset({PLANE_RETIRE_READ, PLANE_PRESERVE_WRITE})


# --- digest helpers -----------------------------------------------------------------------
def _canonical_id_array(ids: object, *, field_name: str) -> list[str]:
    """Non-empty unique strict ids, returned sorted by ascending raw UTF-8 bytes."""
    if not isinstance(ids, (list, tuple)):
        raise ClosedValidationError(f"{field_name}: expected list or tuple of operation ids")
    checked = [_strict_id(item, field_name=f"{field_name}[{idx}]") for idx, item in enumerate(ids)]
    if not checked:
        raise ClosedValidationError(f"{field_name}: must not be empty")
    if len(set(checked)) != len(checked):
        raise ClosedValidationError(f"{field_name}: duplicate operation id")
    return sorted(checked, key=sort_key_utf8)


def compute_legacy_static_source_set_digest(locators: Iterable[ArtifactLocator]) -> str:
    """`static_git_source_set_digest` over unique Git provenance locators sorted by RFC 8785 bytes (L2657-2666)."""
    ordered = sort_artifact_locators(
        locators, expected_type=GIT_ARTIFACT_PROVENANCE_SCHEMA, field_name="static_git_source_locators"
    )
    return domain_jcs_sha256(ADR_DATA_DOMAIN_PREFIXES["legacy_static_source_set"], [loc.to_dict() for loc in ordered])


def compute_retired_read_id_set_digest(operation_ids: Sequence[str]) -> str:
    """`retired_read_operation_ids_digest` over `A` (ADR-0001 L2684-2687)."""
    ids = _canonical_id_array(operation_ids, field_name="retired_read_operation_ids")
    return domain_jcs_sha256(ADR_DATA_DOMAIN_PREFIXES["retired_read_id_set"], ids)


def compute_preserved_write_id_set_digest(operation_ids: Sequence[str]) -> str:
    """`preserved_write_operation_ids_digest` over `B` (ADR-0001 L2689-2692)."""
    ids = _canonical_id_array(operation_ids, field_name="preserved_write_operation_ids")
    return domain_jcs_sha256(ADR_DATA_DOMAIN_PREFIXES["preserved_write_id_set"], ids)


def compute_legacy_read_write_disjointness_digest(
    retired_read_ids: Sequence[str], preserved_write_ids: Sequence[str]
) -> str:
    """`inventory_disjointness_digest` over the closed two-member `Dset` (ADR-0001 L2695-2711)."""
    a_ids = _canonical_id_array(retired_read_ids, field_name="retired_read_operation_ids")
    b_ids = _canonical_id_array(preserved_write_ids, field_name="preserved_write_operation_ids")
    overlap = set(a_ids) & set(b_ids)
    if overlap:
        raise ClosedValidationError(f"inventory_disjointness: read/write overlap {sorted(overlap, key=sort_key_utf8)!r}")
    dset = [
        {"role": "retired_read", "operation_ids": a_ids},
        {"role": "preserved_write", "operation_ids": b_ids},
    ]
    return domain_jcs_sha256(ADR_DATA_DOMAIN_PREFIXES["legacy_read_write_disjointness"], dset)


def _require_digest_match(asserted: object, recomputed: str, *, field_name: str) -> None:
    checked = require_sha256(asserted, field_name=field_name)
    if checked != recomputed:
        raise ClosedValidationError(f"{field_name}: recomputed {recomputed!r} != asserted {checked!r}")


# --- closed value object ------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ClassifiedOperation(_SubjectBase):
    """Closed 9-key classified operation (ADR-0001 L2668-2675): readback identity + plane + class + evidence."""
    KEYS: ClassVar[frozenset[str]] = OPERATION_IDENTITY_KEYS | {"plane", "preserved_class", "inactive_evidence_locator"}
    _LABEL: ClassVar[str] = "classified_operation"
    operation_id: str
    kind: str
    protocol: str
    method: str
    normalized_path_or_selector: str
    resolved_source_refs: tuple[ArtifactLocator, ...]
    plane: str
    preserved_class: str | None
    inactive_evidence_locator: ArtifactLocator | None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        _validate_operation_identity(self, lbl)
        plane = _require_member(self.plane, CLASSIFICATION_PLANES, field_name=f"{lbl}.plane")
        if plane == PLANE_RETIRE_READ:
            if self.preserved_class is not None:
                raise ClosedValidationError(f"{lbl}.preserved_class: must be null for plane 'retire_read'")
        else:
            _require_member(self.preserved_class, PRESERVED_WRITE_CLASS_SET, field_name=f"{lbl}.preserved_class")
        if self.inactive_evidence_locator is not None:
            fn = f"{lbl}.inactive_evidence_locator"
            loc = _typed_locator(self.inactive_evidence_locator, field_name=fn, expected_type=None)
            if loc.artifact_type not in PERMITTED_SOURCE_ARTIFACT_TYPE_SET:
                raise ClosedValidationError(f"{fn}: artifact_type {loc.artifact_type!r} not permitted")
            object.__setattr__(self, "inactive_evidence_locator", loc)

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> ClassifiedOperation:
        lbl = label or cls._LABEL
        m = require_exact_keys(data, cls.KEYS, label=lbl)
        raw_ev = m["inactive_evidence_locator"]
        evidence = None if raw_ev is None else _parse_locator(
            raw_ev, field_name=f"{lbl}.inactive_evidence_locator", expected_type=None
        )
        refs = _parse_locator_list(m["resolved_source_refs"], field_name=f"{lbl}.resolved_source_refs")
        return cls(**{**m, "resolved_source_refs": refs, "inactive_evidence_locator": evidence})


def require_classification_matches_readback(
    classified_operations: Sequence[ClassifiedOperation],
    effective_operations: Sequence[EffectiveOperation],
    *,
    field_name: str = "classified_operations",
) -> None:
    """Verifier check (ADR-0001 L2653-2656): identity fields byte-equal to the readback; inactive iff evidence."""
    classified = _reparse_records(classified_operations, ClassifiedOperation, field_name=field_name)
    effective = _reparse_records(effective_operations, EffectiveOperation, field_name="effective_operations")
    if len(classified) != len(effective):
        raise ClosedValidationError(f"{field_name}: expected {len(effective)} operations, got {len(classified)}")
    for idx, (c_op, e_op) in enumerate(zip(classified, effective, strict=True)):
        if canonicalize_jcs(operation_identity_dict(c_op)) != canonicalize_jcs(operation_identity_dict(e_op)):
            raise ClosedValidationError(f"{field_name}[{idx}]: identity fields differ from the resolved readback")
        inactive = e_op.effective_deployment_state == "inactive"
        if inactive != (c_op.inactive_evidence_locator is not None):
            raise ClosedValidationError(
                f"{field_name}[{idx}].inactive_evidence_locator: required iff the readback state is 'inactive'"
            )


# --- P1 envelope --------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class LegacyReadEndpointInventory(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/legacy_read_endpoint_inventory/v1`, E-policy (15 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema inventory_id migration_run_context_locator legacy_deployment_readback_locator"
        " legacy_deployment_readback_digest legacy_seam_release_locator legacy_seam_release_digest"
        " release_commit_sha static_git_source_locators static_git_source_set_digest classified_operations"
        " retired_read_operation_ids_digest preserved_write_operation_ids_digest inventory_disjointness_digest"
        " finalized_at_utc clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "legacy_read_endpoint_inventory"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "legacy_deployment_readback_locator": LEGACY_DEPLOYMENT_READBACK_SCHEMA,
        "legacy_seam_release_locator": LEGACY_SEAM_RELEASE_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _TYPED_LOCATOR_LISTS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "static_git_source_locators": GIT_ARTIFACT_PROVENANCE_SCHEMA,
    })
    _RECORD_LIST_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({"classified_operations": ClassifiedOperation})

    inventory_id: str
    migration_run_context_locator: ArtifactLocator
    legacy_deployment_readback_locator: ArtifactLocator
    legacy_deployment_readback_digest: str
    legacy_seam_release_locator: ArtifactLocator
    legacy_seam_release_digest: str
    release_commit_sha: str
    static_git_source_locators: tuple[ArtifactLocator, ...]
    static_git_source_set_digest: str
    classified_operations: tuple[ClassifiedOperation, ...]
    retired_read_operation_ids_digest: str
    preserved_write_operation_ids_digest: str
    inventory_disjointness_digest: str
    finalized_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        self._validate_bindings(lbl)
        self._validate_static_sources(lbl)
        self._validate_classification(lbl)
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)

    def _validate_bindings(self, lbl: str) -> None:
        _strict_id(self.inventory_id, field_name=f"{lbl}.inventory_id")
        for loc_attr, dig_attr, schema in (
            ("legacy_deployment_readback_locator", "legacy_deployment_readback_digest", LEGACY_DEPLOYMENT_READBACK_SCHEMA),
            ("legacy_seam_release_locator", "legacy_seam_release_digest", LEGACY_SEAM_RELEASE_SCHEMA),
        ):
            _require_locator_digest_pair(
                getattr(self, loc_attr), getattr(self, dig_attr), expected_type=schema,
                loc_field=f"{lbl}.{loc_attr}", digest_field=f"{lbl}.{dig_attr}",
            )
        validate_hex40(self.release_commit_sha, field_name=f"{lbl}.release_commit_sha")
        _utc6_micros(self.finalized_at_utc, field_name=f"{lbl}.finalized_at_utc")

    def _validate_static_sources(self, lbl: str) -> None:
        sources = _sorted_locator_tuple(
            self.static_git_source_locators,
            field_name=f"{lbl}.static_git_source_locators",
            expected_type=GIT_ARTIFACT_PROVENANCE_SCHEMA,
        )
        object.__setattr__(self, "static_git_source_locators", sources)
        _require_digest_match(
            self.static_git_source_set_digest,
            compute_legacy_static_source_set_digest(sources),
            field_name=f"{lbl}.static_git_source_set_digest",
        )

    def _validate_classification(self, lbl: str) -> None:
        fn = f"{lbl}.classified_operations"
        ops = _reparse_records(self.classified_operations, ClassifiedOperation, field_name=fn)
        sorted_unique_ids(tuple(op.operation_id for op in ops), field_name=f"{fn}.operation_id")
        missing = PRESERVED_WRITE_CLASS_SET - {op.preserved_class for op in ops if op.preserved_class is not None}
        if missing:
            raise ClosedValidationError(f"{fn}: missing preserved write classes {sorted(missing)!r}")
        a_ids = [op.operation_id for op in ops if op.plane == PLANE_RETIRE_READ]
        b_ids = [op.operation_id for op in ops if op.plane == PLANE_PRESERVE_WRITE]
        if not a_ids or not b_ids:
            raise ClosedValidationError(f"{fn}: retired-read and preserved-write sets must both be non-empty")
        _require_digest_match(
            self.retired_read_operation_ids_digest, compute_retired_read_id_set_digest(a_ids),
            field_name=f"{lbl}.retired_read_operation_ids_digest",
        )
        _require_digest_match(
            self.preserved_write_operation_ids_digest, compute_preserved_write_id_set_digest(b_ids),
            field_name=f"{lbl}.preserved_write_operation_ids_digest",
        )
        _require_digest_match(
            self.inventory_disjointness_digest, compute_legacy_read_write_disjointness_digest(a_ids, b_ids),
            field_name=f"{lbl}.inventory_disjointness_digest",
        )
        object.__setattr__(self, "classified_operations", ops)


__all__ = [
    "CLASSIFICATION_PLANES",
    "LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA",
    "PLANE_PRESERVE_WRITE",
    "PLANE_RETIRE_READ",
    "PRESERVED_WRITE_CLASSES",
    "PRESERVED_WRITE_CLASS_SET",
    "ClassifiedOperation",
    "LegacyReadEndpointInventory",
    "compute_legacy_read_write_disjointness_digest",
    "compute_legacy_static_source_set_digest",
    "compute_preserved_write_id_set_digest",
    "compute_retired_read_id_set_digest",
    "require_classification_matches_readback",
]
