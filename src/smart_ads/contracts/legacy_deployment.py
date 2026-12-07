"""Closed legacy deployment-surface enumeration, snapshot and readback contracts (S17 Wave 1; ADR-0001 §§11.4, 12.7)."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA, require_sha256
from smart_ads.contracts.effects import (
    _require_locator_digest_pair,
    _sorted_locator_tuple,
    _strict_id,
    _SubjectBase,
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
from smart_ads.contracts.rollback_protocol import (
    CLOCK_ATTESTATION_SCHEMA,
    CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    sorted_unique_ids,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys
from smart_ads.contracts.seam import GitReleaseIdentity
from smart_ads.contracts.shadow_proof_set import LEGACY_SEAM_RELEASE_SCHEMA, _parse_locator
from smart_ads.contracts.stabilization import _StabilizationEnvelopeBase

LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA: Final[str] = "smart_ads/legacy_surface_enumeration_contract/v1"
LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA: Final[str] = "smart_ads/legacy_deployment_state_snapshot/v1"
LEGACY_DEPLOYMENT_READBACK_SCHEMA: Final[str] = "smart_ads/legacy_deployment_readback/v1"
LEGACY_DEPLOYMENT_SCHEMAS: Final[tuple[str, ...]] = (
    LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA,
    LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA,
    LEGACY_DEPLOYMENT_READBACK_SCHEMA,
)
GIT_ARTIFACT_PROVENANCE_SCHEMA: Final[str] = "smart_ads/git_artifact_provenance/v1"
WHEEL_BUILD_PROVENANCE_SCHEMA: Final[str] = "smart_ads/wheel_build_provenance/v1"
LEGACY_SEAM_CONTRACT_SCHEMA: Final[str] = "smart_ads/legacy_seam_contract/v1"
DEPLOYMENT_CONFIG_EXECUTION_RESULT_SCHEMA: Final[str] = "smart_ads/deployment_config_execution_result/v1"

# Closed permitted predecessor source types (ADR-0001 L2619-2622), sorted by raw UTF-8 bytes.
PERMITTED_SOURCE_ARTIFACT_TYPES: Final[tuple[str, ...]] = (
    CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    DEPLOYMENT_CONFIG_EXECUTION_RESULT_SCHEMA,
    GIT_ARTIFACT_PROVENANCE_SCHEMA,
    IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA,
    LEGACY_SEAM_CONTRACT_SCHEMA,
)
PERMITTED_SOURCE_ARTIFACT_TYPE_SET: Final[frozenset[str]] = frozenset(PERMITTED_SOURCE_ARTIFACT_TYPES)
SNAPSHOT_ROOT_ARTIFACT_TYPES: Final[frozenset[str]] = PERMITTED_SOURCE_ARTIFACT_TYPE_SET - {
    LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA
}
EFFECTIVE_DEPLOYMENT_STATES: Final[frozenset[str]] = frozenset({"active", "inactive"})
OPERATION_IDENTITY_KEYS: Final[frozenset[str]] = frozenset({
    "operation_id", "kind", "protocol", "method", "normalized_path_or_selector", "resolved_source_refs",
})
_OPERATION_STR_FIELDS: Final[tuple[str, ...]] = (
    "operation_id", "kind", "protocol", "method", "normalized_path_or_selector",
)


# --- shared pure helpers ------------------------------------------------------------------
def compute_deployment_source_set_digest(locators: Iterable[ArtifactLocator]) -> str:
    """`deployment_source_set_digest` over unique locators sorted by RFC 8785 bytes (ADR-0001 L2634-2642)."""
    ordered = sort_artifact_locators(locators, field_name="deployment_source_locators")
    for idx, loc in enumerate(ordered):
        if loc.artifact_type not in PERMITTED_SOURCE_ARTIFACT_TYPE_SET:
            raise ClosedValidationError(f"deployment_source_locators[{idx}]: artifact_type {loc.artifact_type!r} not permitted")
    return domain_jcs_sha256(ADR_DATA_DOMAIN_PREFIXES["deployment_source_set"], [loc.to_dict() for loc in ordered])


def _require_member(value: object, allowed: frozenset[str], *, field_name: str) -> str:
    if type(value) is not str or value not in allowed:
        raise ClosedValidationError(f"{field_name}: expected one of {sorted(allowed)!r}, got {value!r}")
    return value


def _require_typed_locator_set(
    values: object, *, field_name: str, allowed_types: frozenset[str]
) -> tuple[ArtifactLocator, ...]:
    """Non-empty, unique, RFC 8785-sorted locators whose `artifact_type` belongs to `allowed_types`."""
    locs = _sorted_locator_tuple(values, field_name=field_name, expected_type=None)
    for idx, loc in enumerate(locs):
        if loc.artifact_type not in allowed_types:
            raise ClosedValidationError(f"{field_name}[{idx}]: artifact_type {loc.artifact_type!r} not permitted")
    return locs


def _parse_locator_list(raw: object, *, field_name: str) -> tuple[ArtifactLocator, ...]:
    if type(raw) is not list:
        raise ClosedValidationError(f"{field_name}: expected JSON array")
    return tuple(_parse_locator(item, field_name=f"{field_name}[{idx}]", expected_type=None) for idx, item in enumerate(raw))


def _require_release_identity(value: object, *, field_name: str) -> GitReleaseIdentity:
    if type(value) is not GitReleaseIdentity:
        raise ClosedValidationError(f"{field_name}: expected GitReleaseIdentity, got {type(value).__name__}")
    try:
        return GitReleaseIdentity.from_dict(value.to_dict())
    except ClosedValidationError as exc:
        raise ClosedValidationError(f"{field_name}: {exc}") from None


def _reparse_records(values: object, cls: Any, *, field_name: str) -> tuple[Any, ...]:
    """Non-empty list/tuple of `cls` instances, each re-validated through its closed dict form."""
    if not isinstance(values, (list, tuple)) or not values:
        raise ClosedValidationError(f"{field_name}: expected non-empty list or tuple of {cls.__name__}")
    out = []
    for idx, item in enumerate(values):
        if type(item) is not cls:
            raise ClosedValidationError(f"{field_name}[{idx}]: expected {cls.__name__}, got {type(item).__name__}")
        out.append(cls.from_dict(item.to_dict(), label=f"{field_name}[{idx}]"))
    return tuple(out)


def _validate_operation_identity(obj: Any, label: str) -> None:
    """Validate the 6 shared operation identity fields and normalize `resolved_source_refs` to a tuple."""
    for attr in _OPERATION_STR_FIELDS:
        _strict_id(getattr(obj, attr), field_name=f"{label}.{attr}")
    refs = _require_typed_locator_set(
        obj.resolved_source_refs,
        field_name=f"{label}.resolved_source_refs",
        allowed_types=PERMITTED_SOURCE_ARTIFACT_TYPE_SET,
    )
    object.__setattr__(obj, "resolved_source_refs", refs)


def operation_identity_dict(op: Any) -> dict[str, Any]:
    """Closed 6-key identity projection shared by readback and classified operations."""
    return {key: value for key, value in op.to_dict().items() if key in OPERATION_IDENTITY_KEYS}


class _ReleaseIdentityField:
    """Adapter giving `GitReleaseIdentity` the `from_dict(data, *, label)` shape `_NESTED_FIELDS` expects."""
    __slots__ = ()

    @staticmethod
    def from_dict(data: object, *, label: str) -> GitReleaseIdentity:
        try:
            return GitReleaseIdentity.from_dict(data)
        except ClosedValidationError as exc:
            raise ClosedValidationError(f"{label}: {exc}") from None


# --- closed value object ------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class EffectiveOperation(_SubjectBase):
    """Closed 7-key effective deployed operation inside `legacy_deployment_readback/v1` (ADR-0001 L2644-2647)."""
    KEYS: ClassVar[frozenset[str]] = OPERATION_IDENTITY_KEYS | {"effective_deployment_state"}
    _LABEL: ClassVar[str] = "effective_operation"
    operation_id: str
    kind: str
    protocol: str
    method: str
    normalized_path_or_selector: str
    resolved_source_refs: tuple[ArtifactLocator, ...]
    effective_deployment_state: str

    def __post_init__(self) -> None:
        _validate_operation_identity(self, self._LABEL)
        _require_member(
            self.effective_deployment_state, EFFECTIVE_DEPLOYMENT_STATES,
            field_name=f"{self._LABEL}.effective_deployment_state",
        )

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> EffectiveOperation:
        lbl = label or cls._LABEL
        m = require_exact_keys(data, cls.KEYS, label=lbl)
        refs = _parse_locator_list(m["resolved_source_refs"], field_name=f"{lbl}.resolved_source_refs")
        return cls(**{**m, "resolved_source_refs": refs})


# --- P1 envelopes -------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class LegacySurfaceEnumerationContract(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/legacy_surface_enumeration_contract/v1`, H-policy (12 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema enumeration_contract_id root_selectors traversal_algorithm_id traversal_algorithm_digest"
        " normalization_algorithm_id normalization_algorithm_digest operation_id_derivation_id"
        " operation_id_derivation_digest completeness_check_ids permitted_source_artifact_types"
        " issued_at_utc valid_until_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "legacy_surface_enumeration_contract"

    enumeration_contract_id: str
    root_selectors: tuple[str, ...]
    traversal_algorithm_id: str
    traversal_algorithm_digest: str
    normalization_algorithm_id: str
    normalization_algorithm_digest: str
    operation_id_derivation_id: str
    operation_id_derivation_digest: str
    completeness_check_ids: tuple[str, ...]
    permitted_source_artifact_types: tuple[str, ...]
    issued_at_utc: str
    valid_until_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        for attr in ("enumeration_contract_id", "traversal_algorithm_id", "normalization_algorithm_id", "operation_id_derivation_id"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        for attr in ("traversal_algorithm_digest", "normalization_algorithm_digest", "operation_id_derivation_digest"):
            require_sha256(getattr(self, attr), field_name=f"{lbl}.{attr}")
        for attr in ("root_selectors", "completeness_check_ids"):
            object.__setattr__(self, attr, sorted_unique_ids(getattr(self, attr), field_name=f"{lbl}.{attr}"))
        types = sorted_unique_ids(self.permitted_source_artifact_types, field_name=f"{lbl}.permitted_source_artifact_types")
        if types != PERMITTED_SOURCE_ARTIFACT_TYPES:
            raise ClosedValidationError(f"{lbl}.permitted_source_artifact_types: expected exactly {list(PERMITTED_SOURCE_ARTIFACT_TYPES)!r}")
        object.__setattr__(self, "permitted_source_artifact_types", types)
        issued_us = _utc6_micros(self.issued_at_utc, field_name=f"{lbl}.issued_at_utc")
        if _utc6_micros(self.valid_until_utc, field_name=f"{lbl}.valid_until_utc") <= issued_us:
            raise ClosedValidationError(f"{lbl}.valid_until_utc: must be strictly after issued_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)


@dataclass(frozen=True, slots=True)
class LegacyDeploymentStateSnapshot(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/legacy_deployment_state_snapshot/v1`, E-policy (13 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema snapshot_id migration_run_context_locator environment_ref cell_ref captured_at_utc"
        " clock_attestation_locator deployed_release_identity runtime_binary_digest effective_configuration_digest"
        " routing_digest service_graph_digest configured_source_root_locators linearization_id".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "legacy_deployment_state_snapshot"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _NESTED_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({"deployed_release_identity": _ReleaseIdentityField})
    _TYPED_LOCATOR_LISTS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "configured_source_root_locators": None,  # type: ignore[dict-item]
    })

    snapshot_id: str
    migration_run_context_locator: ArtifactLocator
    environment_ref: str
    cell_ref: str
    captured_at_utc: str
    clock_attestation_locator: ArtifactLocator
    deployed_release_identity: GitReleaseIdentity
    runtime_binary_digest: str
    effective_configuration_digest: str
    routing_digest: str
    service_graph_digest: str
    configured_source_root_locators: tuple[ArtifactLocator, ...]
    linearization_id: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        for attr in ("snapshot_id", "environment_ref", "cell_ref", "linearization_id"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        _utc6_micros(self.captured_at_utc, field_name=f"{lbl}.captured_at_utc")
        identity = _require_release_identity(self.deployed_release_identity, field_name=f"{lbl}.deployed_release_identity")
        object.__setattr__(self, "deployed_release_identity", identity)
        for attr in ("runtime_binary_digest", "effective_configuration_digest", "routing_digest", "service_graph_digest"):
            require_sha256(getattr(self, attr), field_name=f"{lbl}.{attr}")
        roots = _require_typed_locator_set(
            self.configured_source_root_locators,
            field_name=f"{lbl}.configured_source_root_locators",
            allowed_types=SNAPSHOT_ROOT_ARTIFACT_TYPES,
        )
        object.__setattr__(self, "configured_source_root_locators", roots)
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)


@dataclass(frozen=True, slots=True)
class LegacyDeploymentReadback(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/legacy_deployment_readback/v1`, E-policy (18 core keys + `integrity`; ADR-0001 L2585-2649)."""
    SCHEMA: ClassVar[str] = LEGACY_DEPLOYMENT_READBACK_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator legacy_seam_release_locator legacy_seam_release_digest"
        " captured_at_utc clock_attestation_locator environment_ref cell_ref deployed_release_identity"
        " runtime_binary_digest legacy_deployment_state_snapshot_locator legacy_surface_enumeration_contract_locator"
        " capture_tool_git_artifact_provenance_locator capture_tool_wheel_build_provenance_locator"
        " capture_method_version capture_algorithm_digest deployment_source_locators deployment_source_set_digest"
        " effective_operations".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "legacy_deployment_readback"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "legacy_seam_release_locator": LEGACY_SEAM_RELEASE_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
        "legacy_deployment_state_snapshot_locator": LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA,
        "legacy_surface_enumeration_contract_locator": LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA,
        "capture_tool_git_artifact_provenance_locator": GIT_ARTIFACT_PROVENANCE_SCHEMA,
        "capture_tool_wheel_build_provenance_locator": WHEEL_BUILD_PROVENANCE_SCHEMA,
    })
    _NESTED_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({"deployed_release_identity": _ReleaseIdentityField})
    _TYPED_LOCATOR_LISTS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "deployment_source_locators": None,  # type: ignore[dict-item]
    })
    _RECORD_LIST_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({"effective_operations": EffectiveOperation})

    migration_run_context_locator: ArtifactLocator
    legacy_seam_release_locator: ArtifactLocator
    legacy_seam_release_digest: str
    captured_at_utc: str
    clock_attestation_locator: ArtifactLocator
    environment_ref: str
    cell_ref: str
    deployed_release_identity: GitReleaseIdentity
    runtime_binary_digest: str
    legacy_deployment_state_snapshot_locator: ArtifactLocator
    legacy_surface_enumeration_contract_locator: ArtifactLocator
    capture_tool_git_artifact_provenance_locator: ArtifactLocator
    capture_tool_wheel_build_provenance_locator: ArtifactLocator
    capture_method_version: str
    capture_algorithm_digest: str
    deployment_source_locators: tuple[ArtifactLocator, ...]
    deployment_source_set_digest: str
    effective_operations: tuple[EffectiveOperation, ...]
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        self._validate_scalars(lbl)
        source_keys = self._validate_sources(lbl)
        self._validate_operations(lbl, source_keys)
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)

    def _validate_scalars(self, lbl: str) -> None:
        _require_locator_digest_pair(
            self.legacy_seam_release_locator, self.legacy_seam_release_digest,
            expected_type=LEGACY_SEAM_RELEASE_SCHEMA,
            loc_field=f"{lbl}.legacy_seam_release_locator", digest_field=f"{lbl}.legacy_seam_release_digest",
        )
        for attr in ("environment_ref", "cell_ref", "capture_method_version"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        for attr in ("runtime_binary_digest", "capture_algorithm_digest"):
            require_sha256(getattr(self, attr), field_name=f"{lbl}.{attr}")
        _utc6_micros(self.captured_at_utc, field_name=f"{lbl}.captured_at_utc")
        identity = _require_release_identity(self.deployed_release_identity, field_name=f"{lbl}.deployed_release_identity")
        object.__setattr__(self, "deployed_release_identity", identity)

    def _validate_sources(self, lbl: str) -> frozenset[bytes]:
        fn = f"{lbl}.deployment_source_locators"
        sources = _require_typed_locator_set(
            self.deployment_source_locators, field_name=fn, allowed_types=PERMITTED_SOURCE_ARTIFACT_TYPE_SET
        )
        missing = PERMITTED_SOURCE_ARTIFACT_TYPE_SET - {loc.artifact_type for loc in sources}
        if missing:
            raise ClosedValidationError(f"{fn}: missing permitted source types {sorted(missing)!r}")
        object.__setattr__(self, "deployment_source_locators", sources)
        asserted = require_sha256(self.deployment_source_set_digest, field_name=f"{lbl}.deployment_source_set_digest")
        recomputed = compute_deployment_source_set_digest(sources)
        if asserted != recomputed:
            raise ClosedValidationError(
                f"{lbl}.deployment_source_set_digest: recomputed {recomputed!r} != asserted {asserted!r}"
            )
        return frozenset(canonicalize_jcs(loc.to_dict()) for loc in sources)

    def _validate_operations(self, lbl: str, source_keys: frozenset[bytes]) -> None:
        fn = f"{lbl}.effective_operations"
        ops = _reparse_records(self.effective_operations, EffectiveOperation, field_name=fn)
        sorted_unique_ids(tuple(op.operation_id for op in ops), field_name=f"{fn}.operation_id")
        for idx, op in enumerate(ops):
            for ref in op.resolved_source_refs:
                if canonicalize_jcs(ref.to_dict()) not in source_keys:
                    raise ClosedValidationError(
                        f"{fn}[{idx}].resolved_source_refs: locator not in deployment_source_locators"
                    )
        object.__setattr__(self, "effective_operations", ops)


__all__ = [
    "DEPLOYMENT_CONFIG_EXECUTION_RESULT_SCHEMA",
    "EFFECTIVE_DEPLOYMENT_STATES",
    "GIT_ARTIFACT_PROVENANCE_SCHEMA",
    "LEGACY_DEPLOYMENT_READBACK_SCHEMA",
    "LEGACY_DEPLOYMENT_SCHEMAS",
    "LEGACY_DEPLOYMENT_STATE_SNAPSHOT_SCHEMA",
    "LEGACY_SEAM_CONTRACT_SCHEMA",
    "LEGACY_SURFACE_ENUMERATION_CONTRACT_SCHEMA",
    "OPERATION_IDENTITY_KEYS",
    "PERMITTED_SOURCE_ARTIFACT_TYPES",
    "PERMITTED_SOURCE_ARTIFACT_TYPE_SET",
    "SNAPSHOT_ROOT_ARTIFACT_TYPES",
    "WHEEL_BUILD_PROVENANCE_SCHEMA",
    "EffectiveOperation",
    "LegacyDeploymentReadback",
    "LegacyDeploymentStateSnapshot",
    "LegacySurfaceEnumerationContract",
    "compute_deployment_source_set_digest",
    "operation_identity_dict",
]
