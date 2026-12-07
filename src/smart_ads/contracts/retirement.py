"""Closed legacy read-plane retirement target, result, 168-hour bucket and record contracts (S17 W2; ADR-0001 §§11.3, 12.3, 12.7).

Pure contract layer. Cross-artifact checks that need the resolved inventory (the retired set ``A``, the
per-bucket observation coverage of ``A``, bucket contiguity across the 168 locators) belong to the verifier.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from itertools import pairwise
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import (
    RUN_CONTEXT_SCHEMA, _require_strict_bool, require_literal_true, require_prefixed_ref, require_sha256,
)
from smart_ads.contracts.effects import (
    EffectProof, _reparse_p1, _require_locator_digest_pair, _safe_int, _strict_id, _SubjectBase, _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.gate4_cutover import _micros_to_utc6, _subject_locator, _utc6_micros
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.rollback_execution import _require_same_identity
from smart_ads.contracts.rollback_protocol import (
    CLOCK_ATTESTATION_SCHEMA, _require_exact_int, _require_exact_str, sort_key_utf8,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, require_mapping
from smart_ads.contracts.stabilization import (
    STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA, MonitorHeartbeat, _coerce_record, _StabilizationEnvelopeBase,
)

RETIREMENT_EXECUTION_RESULT_SCHEMA: Final[str] = "smart_ads/retirement_execution_result/v1"
RETIREMENT_HOUR_BUCKET_SCHEMA: Final[str] = "smart_ads/retirement_hour_bucket/v1"
RETIREMENT_VERIFICATION_RECORD_SCHEMA: Final[str] = "smart_ads/retirement_verification_record/v1"
RETIREMENT_SCHEMAS: Final[tuple[str, ...]] = (
    RETIREMENT_EXECUTION_RESULT_SCHEMA,
    RETIREMENT_HOUR_BUCKET_SCHEMA,
    RETIREMENT_VERIFICATION_RECORD_SCHEMA,
)
RETIREMENT_TARGET_KIND: Final[str] = "retirement_target"
RETIREMENT_ACTION: Final[str] = "legacy_read_retirement"
RETIREMENT_DAG_SLOT: Final[str] = "retirement_effect_proof"
RETIREMENT_BUCKET_COUNT: Final[int] = 168
RETIREMENT_REQUIRED_GAP_COUNT: Final[int] = 0
RETIREMENT_HOUR_MICROS: Final[int] = 3_600_000_000
RETIREMENT_WINDOW_MICROS: Final[int] = RETIREMENT_BUCKET_COUNT * RETIREMENT_HOUR_MICROS
RETIREMENT_MONITOR_HEARTBEAT_COUNT: Final[int] = 2

# Sibling S17 schema ids (W1 modules), pinned privately as strings so this module never imports them.
_LEGACY_DEPLOYMENT_READBACK_SCHEMA: Final[str] = "smart_ads/legacy_deployment_readback/v1"
_LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA: Final[str] = "smart_ads/legacy_read_endpoint_inventory/v1"

def compute_retirement_bucket_window(effective_retirement_at_utc: str, bucket_index: int) -> tuple[str, str]:
    """Return exact relative `[start, end)` UTC-6 strings for `bucket_index` (no civil-hour rounding)."""
    if type(bucket_index) is not int or not (0 <= bucket_index < RETIREMENT_BUCKET_COUNT):
        raise ClosedValidationError(
            f"bucket_index: expected int in [0, {RETIREMENT_BUCKET_COUNT - 1}], got {bucket_index!r}"
        )
    t_eff_us = _utc6_micros(effective_retirement_at_utc, field_name="effective_retirement_at_utc")
    start_us = t_eff_us + bucket_index * RETIREMENT_HOUR_MICROS
    return _micros_to_utc6(start_us), _micros_to_utc6(start_us + RETIREMENT_HOUR_MICROS)


def compute_retirement_coverage_end_utc(effective_retirement_at_utc: str) -> str:
    """Return exact end UTC-6 timestamp `effective_retirement_at_utc + 168h`."""
    t_eff_us = _utc6_micros(effective_retirement_at_utc, field_name="effective_retirement_at_utc")
    return _micros_to_utc6(t_eff_us + RETIREMENT_WINDOW_MICROS)


def _require_digest_pairs(obj: object, pairs: tuple[tuple[str, str, str], ...], *, label: str) -> None:
    for loc_attr, dig_attr, expected in pairs:
        _require_locator_digest_pair(
            getattr(obj, loc_attr), getattr(obj, dig_attr), expected_type=expected,
            loc_field=f"{label}.{loc_attr}", digest_field=f"{label}.{dig_attr}",
        )


def _ascending_ids(raw: object, *, field_name: str, allow_empty: bool) -> tuple[str, ...]:
    """Exact array of non-empty strings, unique and strictly ascending by raw UTF-8 bytes."""
    if not isinstance(raw, (list, tuple)):
        raise ClosedValidationError(f"{field_name}: expected JSON array of strings")
    ids = tuple(_strict_id(item, field_name=f"{field_name}[{idx}]") for idx, item in enumerate(raw))
    if not allow_empty and not ids:
        raise ClosedValidationError(f"{field_name}: must not be empty")
    if any(sort_key_utf8(left) >= sort_key_utf8(right) for left, right in pairwise(ids)):
        raise ClosedValidationError(f"{field_name}: ids must be unique and strictly ascending by raw UTF-8 bytes")
    return ids


def _validate_scope_refs(obj: Any, *, label: str) -> None:
    require_sha256(obj.decommission_configuration_digest, field_name=f"{label}.decommission_configuration_digest")
    require_prefixed_ref(obj.tenant_ref, field_name=f"{label}.tenant_ref", prefix="tenant")
    require_prefixed_ref(obj.binding_ref, field_name=f"{label}.binding_ref", prefix="binding")
    _strict_id(obj.target_resource_ref, field_name=f"{label}.target_resource_ref")


RETIREMENT_TARGET_KEYS: Final[frozenset[str]] = frozenset(
    "subject_kind migration_run_context_locator stabilization_period_completion_record_locator"
    " legacy_read_endpoint_inventory_locator legacy_read_endpoint_inventory_digest"
    " pre_effect_legacy_deployment_readback_locator pre_effect_legacy_deployment_readback_digest"
    " decommission_configuration_digest tenant_ref binding_ref target_resource_ref".split()
)
_TARGET_LOCATOR_TYPES: Final[Mapping[str, str]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "stabilization_period_completion_record_locator": STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA,
    "legacy_read_endpoint_inventory_locator": _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA,
    "pre_effect_legacy_deployment_readback_locator": _LEGACY_DEPLOYMENT_READBACK_SCHEMA,
})
_TARGET_PAIRS: Final[tuple[tuple[str, str, str], ...]] = (
    ("legacy_read_endpoint_inventory_locator", "legacy_read_endpoint_inventory_digest",
     _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA),
    ("pre_effect_legacy_deployment_readback_locator", "pre_effect_legacy_deployment_readback_digest",
     _LEGACY_DEPLOYMENT_READBACK_SCHEMA),
)
# `RetirementTarget` member -> `RetirementExecutionResult` field carrying the same identity (7 pairs).
# The target's `pre_effect_legacy_deployment_readback_*` is the pre-authorization readback and is
# intentionally distinct from the result's immediate pre-effect `pre_effect_boundary_readback_*`.
_SUBJECT_RESULT_PARITY: Final[tuple[tuple[str, str], ...]] = (
    ("migration_run_context_locator", "migration_run_context_locator"),
    ("legacy_read_endpoint_inventory_locator", "legacy_read_endpoint_inventory_locator"),
    ("legacy_read_endpoint_inventory_digest", "legacy_read_endpoint_inventory_digest"),
    ("decommission_configuration_digest", "decommission_configuration_digest"),
    ("tenant_ref", "tenant_ref"),
    ("binding_ref", "binding_ref"),
    ("target_resource_ref", "target_resource_ref"),
)


@dataclass(frozen=True, slots=True)
class RetirementTarget(_SubjectBase):
    """Closed ADR §12.3 ``retirement_target`` effect subject (exactly 11 keys, ADR:2938-2945)."""
    KEYS: ClassVar[frozenset[str]] = RETIREMENT_TARGET_KEYS
    _LABEL: ClassVar[str] = "retirement_target"
    subject_kind: str
    migration_run_context_locator: ArtifactLocator
    stabilization_period_completion_record_locator: ArtifactLocator
    legacy_read_endpoint_inventory_locator: ArtifactLocator
    legacy_read_endpoint_inventory_digest: str
    pre_effect_legacy_deployment_readback_locator: ArtifactLocator
    pre_effect_legacy_deployment_readback_digest: str
    decommission_configuration_digest: str
    tenant_ref: str
    binding_ref: str
    target_resource_ref: str

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> RetirementTarget:
        lbl = label or cls._LABEL
        m = require_exact_keys(require_mapping(data, label=lbl), cls.KEYS, label=lbl)
        kw: dict[str, Any] = dict(m)
        for name, expected_type in _TARGET_LOCATOR_TYPES.items():
            kw[name] = _subject_locator(m[name], field_name=f"{lbl}.{name}", expected_type=expected_type)
        return cls(**kw)

    def __post_init__(self) -> None:
        lbl = self._LABEL
        _require_exact_str(self.subject_kind, expected=RETIREMENT_TARGET_KIND, field_name=f"{lbl}.subject_kind")
        for name, expected_type in _TARGET_LOCATOR_TYPES.items():
            _typed_locator(getattr(self, name), field_name=f"{lbl}.{name}", expected_type=expected_type)
        _require_digest_pairs(self, _TARGET_PAIRS, label=lbl)
        _validate_scope_refs(self, label=lbl)


@dataclass(frozen=True, slots=True)
class RetiredReadCallObservation(_SubjectBase):
    """Per-retired-operation direct legacy call count inside one retirement bucket (2 keys)."""
    KEYS: ClassVar[frozenset[str]] = frozenset({"operation_id", "direct_call_count"})
    _LABEL: ClassVar[str] = "retired_read_call_observation"
    operation_id: str
    direct_call_count: int

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> RetiredReadCallObservation:
        lbl = label or cls._LABEL
        m = require_exact_keys(require_mapping(data, label=lbl), cls.KEYS, label=lbl)
        return cls(operation_id=m["operation_id"], direct_call_count=m["direct_call_count"])

    def __post_init__(self) -> None:
        lbl = self._LABEL
        _strict_id(self.operation_id, field_name=f"{lbl}.operation_id")
        _safe_int(self.direct_call_count, field_name=f"{lbl}.direct_call_count", minimum=0)


@dataclass(frozen=True, slots=True)
class RetirementExecutionResult(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/retirement_execution_result/v1` (20 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = RETIREMENT_EXECUTION_RESULT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema retirement_result_id migration_run_context_locator legacy_read_endpoint_inventory_locator"
        " legacy_read_endpoint_inventory_digest decommission_configuration_digest tenant_ref binding_ref"
        " target_resource_ref retired_read_operation_ids_digest actual_changed_operation_ids"
        " changed_preserved_operation_ids reservation_boundary_readback_locator"
        " reservation_boundary_readback_digest pre_effect_boundary_readback_locator"
        " pre_effect_boundary_readback_digest effective_retirement_at_utc completed_at_utc"
        " clock_attestation_locator write_plane_and_ibvi_ads_preserved".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "retirement_execution_result"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "legacy_read_endpoint_inventory_locator": _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA,
        "reservation_boundary_readback_locator": _LEGACY_DEPLOYMENT_READBACK_SCHEMA,
        "pre_effect_boundary_readback_locator": _LEGACY_DEPLOYMENT_READBACK_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _PAIRS: ClassVar[tuple[tuple[str, str, str], ...]] = (
        ("legacy_read_endpoint_inventory_locator", "legacy_read_endpoint_inventory_digest",
         _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA),
        ("reservation_boundary_readback_locator", "reservation_boundary_readback_digest",
         _LEGACY_DEPLOYMENT_READBACK_SCHEMA),
        ("pre_effect_boundary_readback_locator", "pre_effect_boundary_readback_digest",
         _LEGACY_DEPLOYMENT_READBACK_SCHEMA),
    )

    retirement_result_id: str
    migration_run_context_locator: ArtifactLocator
    legacy_read_endpoint_inventory_locator: ArtifactLocator
    legacy_read_endpoint_inventory_digest: str
    decommission_configuration_digest: str
    tenant_ref: str
    binding_ref: str
    target_resource_ref: str
    retired_read_operation_ids_digest: str
    actual_changed_operation_ids: tuple[str, ...]
    changed_preserved_operation_ids: tuple[str, ...]
    reservation_boundary_readback_locator: ArtifactLocator
    reservation_boundary_readback_digest: str
    pre_effect_boundary_readback_locator: ArtifactLocator
    pre_effect_boundary_readback_digest: str
    effective_retirement_at_utc: str
    completed_at_utc: str
    clock_attestation_locator: ArtifactLocator
    write_plane_and_ibvi_ads_preserved: bool
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        _strict_id(self.retirement_result_id, field_name=f"{lbl}.retirement_result_id")
        _require_digest_pairs(self, self._PAIRS, label=lbl)
        _validate_scope_refs(self, label=lbl)
        require_sha256(self.retired_read_operation_ids_digest, field_name=f"{lbl}.retired_read_operation_ids_digest")
        changed = _ascending_ids(
            self.actual_changed_operation_ids, field_name=f"{lbl}.actual_changed_operation_ids", allow_empty=False
        )
        preserved = _ascending_ids(
            self.changed_preserved_operation_ids, field_name=f"{lbl}.changed_preserved_operation_ids", allow_empty=True
        )
        if preserved:
            raise ClosedValidationError(f"{lbl}.changed_preserved_operation_ids: must be empty")
        object.__setattr__(self, "actual_changed_operation_ids", changed)
        object.__setattr__(self, "changed_preserved_operation_ids", ())
        require_literal_true(
            self.write_plane_and_ibvi_ads_preserved, field_name=f"{lbl}.write_plane_and_ibvi_ads_preserved"
        )
        t_eff_us = _utc6_micros(self.effective_retirement_at_utc, field_name=f"{lbl}.effective_retirement_at_utc")
        if _utc6_micros(self.completed_at_utc, field_name=f"{lbl}.completed_at_utc") < t_eff_us:
            raise ClosedValidationError(f"{lbl}.completed_at_utc: must not precede effective_retirement_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)


@dataclass(frozen=True, slots=True)
class RetirementHourBucket(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/retirement_hour_bucket/v1` (21 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = RETIREMENT_HOUR_BUCKET_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema bucket_id migration_run_context_locator retirement_execution_result_locator"
        " retirement_execution_result_digest legacy_read_endpoint_inventory_locator"
        " legacy_read_endpoint_inventory_digest retired_read_operation_ids_digest effective_retirement_at_utc"
        " bucket_index bucket_start_at_utc bucket_end_at_utc gateway_query_count direct_legacy_read_call_count"
        " retired_read_call_observations routing_coverage_complete telemetry_source_ref monitor_heartbeats"
        " retirement_slo_met evaluated_at_utc clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "retirement_hour_bucket"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "retirement_execution_result_locator": RETIREMENT_EXECUTION_RESULT_SCHEMA,
        "legacy_read_endpoint_inventory_locator": _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _RECORD_LIST_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({
        "monitor_heartbeats": MonitorHeartbeat,
        "retired_read_call_observations": RetiredReadCallObservation,
    })
    _PAIRS: ClassVar[tuple[tuple[str, str, str], ...]] = (
        ("retirement_execution_result_locator", "retirement_execution_result_digest",
         RETIREMENT_EXECUTION_RESULT_SCHEMA),
        ("legacy_read_endpoint_inventory_locator", "legacy_read_endpoint_inventory_digest",
         _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA),
    )

    bucket_id: str
    migration_run_context_locator: ArtifactLocator
    retirement_execution_result_locator: ArtifactLocator
    retirement_execution_result_digest: str
    legacy_read_endpoint_inventory_locator: ArtifactLocator
    legacy_read_endpoint_inventory_digest: str
    retired_read_operation_ids_digest: str
    effective_retirement_at_utc: str
    bucket_index: int
    bucket_start_at_utc: str
    bucket_end_at_utc: str
    gateway_query_count: int
    direct_legacy_read_call_count: int
    retired_read_call_observations: tuple[RetiredReadCallObservation, ...]
    routing_coverage_complete: bool
    telemetry_source_ref: str
    monitor_heartbeats: tuple[MonitorHeartbeat, ...]
    retirement_slo_met: bool
    evaluated_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        for attr in ("bucket_id", "telemetry_source_ref"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        _require_digest_pairs(self, self._PAIRS, label=lbl)
        require_sha256(self.retired_read_operation_ids_digest, field_name=f"{lbl}.retired_read_operation_ids_digest")
        start_str, end_str = compute_retirement_bucket_window(self.effective_retirement_at_utc, self.bucket_index)
        _require_exact_str(self.bucket_start_at_utc, expected=start_str, field_name=f"{lbl}.bucket_start_at_utc")
        _require_exact_str(self.bucket_end_at_utc, expected=end_str, field_name=f"{lbl}.bucket_end_at_utc")
        start_us = _utc6_micros(start_str, field_name=f"{lbl}.bucket_start_at_utc")
        end_us = _utc6_micros(end_str, field_name=f"{lbl}.bucket_end_at_utc")
        if _utc6_micros(self.evaluated_at_utc, field_name=f"{lbl}.evaluated_at_utc") < end_us:
            raise ClosedValidationError(f"{lbl}.evaluated_at_utc: must not precede bucket_end_at_utc")
        self._validate_counts_and_slo(lbl, start_us, end_us)
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)

    def _validate_counts_and_slo(self, lbl: str, start_us: int, end_us: int) -> None:
        gw = _safe_int(self.gateway_query_count, field_name=f"{lbl}.gateway_query_count", minimum=0)
        direct = _safe_int(self.direct_legacy_read_call_count, field_name=f"{lbl}.direct_legacy_read_call_count", minimum=0)
        heartbeats = self._validate_heartbeats(lbl, start_us, end_us)
        self._validate_observations(lbl, direct)
        coverage = _require_strict_bool(self.routing_coverage_complete, field_name=f"{lbl}.routing_coverage_complete")
        _require_strict_bool(self.retirement_slo_met, field_name=f"{lbl}.retirement_slo_met")
        expected = gw > 0 and direct == 0 and coverage is True and all(hb.healthy is True for hb in heartbeats)
        if self.retirement_slo_met is not expected:
            raise ClosedValidationError(
                f"{lbl}.retirement_slo_met: asserted {self.retirement_slo_met} != recomputed {expected}"
            )

    def _validate_heartbeats(self, lbl: str, start_us: int, end_us: int) -> tuple[MonitorHeartbeat, ...]:
        fn = f"{lbl}.monitor_heartbeats"
        raw = self.monitor_heartbeats
        if not isinstance(raw, (list, tuple)) or len(raw) != RETIREMENT_MONITOR_HEARTBEAT_COUNT:
            raise ClosedValidationError(f"{fn}: expected exactly {RETIREMENT_MONITOR_HEARTBEAT_COUNT} heartbeats")
        hbs = tuple(_coerce_record(item, MonitorHeartbeat, field_name=f"{fn}[{idx}]") for idx, item in enumerate(raw))
        if sort_key_utf8(hbs[0].monitor_ref) >= sort_key_utf8(hbs[1].monitor_ref):
            raise ClosedValidationError(f"{fn}: monitor_ref must be pairwise distinct and ascending")
        for idx, hb in enumerate(hbs):
            hb_us = _utc6_micros(hb.heartbeat_at_utc, field_name=f"{fn}[{idx}].heartbeat_at_utc")
            if not start_us <= hb_us < end_us:
                raise ClosedValidationError(f"{fn}[{idx}].heartbeat_at_utc: outside [bucket_start, bucket_end)")
        object.__setattr__(self, "monitor_heartbeats", hbs)
        return hbs

    def _validate_observations(self, lbl: str, direct: int) -> None:
        fn = f"{lbl}.retired_read_call_observations"
        raw = self.retired_read_call_observations
        if not isinstance(raw, (list, tuple)) or not raw:
            raise ClosedValidationError(f"{fn}: expected non-empty array (one entry per retired read operation)")
        obs = tuple(
            _coerce_record(item, RetiredReadCallObservation, field_name=f"{fn}[{idx}]") for idx, item in enumerate(raw)
        )
        _ascending_ids([o.operation_id for o in obs], field_name=f"{fn}.operation_id", allow_empty=False)
        total = sum(o.direct_call_count for o in obs)
        if total != direct:
            raise ClosedValidationError(f"{fn}: direct_call_count sum {total} != direct_legacy_read_call_count {direct}")
        object.__setattr__(self, "retired_read_call_observations", obs)


@dataclass(frozen=True, slots=True)
class RetirementVerificationRecord(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/retirement_verification_record/v1` (16 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = RETIREMENT_VERIFICATION_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema verification_id migration_run_context_locator retirement_effect_proof_locator"
        " retirement_execution_result_locator retirement_execution_result_digest"
        " legacy_read_endpoint_inventory_locator legacy_read_endpoint_inventory_digest effective_retirement_at_utc"
        " coverage_start_at_utc coverage_end_at_utc bucket_locators bucket_count gap_count completed_at_utc"
        " clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "retirement_verification_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "retirement_effect_proof_locator": EffectProof.SCHEMA,
        "retirement_execution_result_locator": RETIREMENT_EXECUTION_RESULT_SCHEMA,
        "legacy_read_endpoint_inventory_locator": _LEGACY_READ_ENDPOINT_INVENTORY_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _TYPED_LOCATOR_LISTS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "bucket_locators": RETIREMENT_HOUR_BUCKET_SCHEMA,
    })
    _PAIRS: ClassVar[tuple[tuple[str, str, str], ...]] = RetirementHourBucket._PAIRS

    verification_id: str
    migration_run_context_locator: ArtifactLocator
    retirement_effect_proof_locator: ArtifactLocator
    retirement_execution_result_locator: ArtifactLocator
    retirement_execution_result_digest: str
    legacy_read_endpoint_inventory_locator: ArtifactLocator
    legacy_read_endpoint_inventory_digest: str
    effective_retirement_at_utc: str
    coverage_start_at_utc: str
    coverage_end_at_utc: str
    bucket_locators: tuple[ArtifactLocator, ...]
    bucket_count: int
    gap_count: int
    completed_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        _strict_id(self.verification_id, field_name=f"{lbl}.verification_id")
        _require_digest_pairs(self, self._PAIRS, label=lbl)
        t_eff_us = _utc6_micros(self.effective_retirement_at_utc, field_name=f"{lbl}.effective_retirement_at_utc")
        _require_exact_str(
            self.coverage_start_at_utc, expected=self.effective_retirement_at_utc, field_name=f"{lbl}.coverage_start_at_utc"
        )
        exp_end = compute_retirement_coverage_end_utc(self.effective_retirement_at_utc)
        _require_exact_str(self.coverage_end_at_utc, expected=exp_end, field_name=f"{lbl}.coverage_end_at_utc")
        end_us = _utc6_micros(exp_end, field_name=f"{lbl}.coverage_end_at_utc")
        if _utc6_micros(self.completed_at_utc, field_name=f"{lbl}.completed_at_utc") < max(t_eff_us, end_us):
            raise ClosedValidationError(f"{lbl}.completed_at_utc: must not precede coverage_end_at_utc")
        _require_exact_int(self.bucket_count, expected=RETIREMENT_BUCKET_COUNT, field_name=f"{lbl}.bucket_count")
        _require_exact_int(self.gap_count, expected=RETIREMENT_REQUIRED_GAP_COUNT, field_name=f"{lbl}.gap_count")
        object.__setattr__(self, "bucket_locators", self._validated_bucket_locators(lbl))
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)

    def _validated_bucket_locators(self, lbl: str) -> tuple[ArtifactLocator, ...]:
        """Flat tuple of exactly 168 unique typed bucket locators (index order is checked by the verifier)."""
        raw = self.bucket_locators
        if not isinstance(raw, (list, tuple)) or len(raw) != RETIREMENT_BUCKET_COUNT:
            raise ClosedValidationError(f"{lbl}.bucket_locators: expected exact tuple of {RETIREMENT_BUCKET_COUNT} locators")
        buckets = tuple(
            _typed_locator(loc, field_name=f"{lbl}.bucket_locators[{idx}]", expected_type=RETIREMENT_HOUR_BUCKET_SCHEMA)
            for idx, loc in enumerate(raw)
        )
        if len({canonicalize_jcs(b.to_dict()) for b in buckets}) != RETIREMENT_BUCKET_COUNT:
            raise ClosedValidationError(f"{lbl}.bucket_locators: duplicate bucket locator")
        return buckets


def validate_retirement_target_subject(
    raw_subject: Mapping[str, Any] | RetirementTarget, result: RetirementExecutionResult | None = None
) -> RetirementTarget:
    """Enforce the closed 11-key ``retirement_target`` subject and, if given, exact parity with ``result``."""
    lbl = "retirement_target_subject"
    subject: object = raw_subject
    if isinstance(raw_subject, RetirementTarget):
        if type(raw_subject) is not RetirementTarget:
            raise ClosedValidationError(f"{lbl}: expected RetirementTarget, got {type(raw_subject).__name__}")
        subject = raw_subject.to_dict()
    parsed = RetirementTarget.from_dict(subject, label=lbl)
    if result is None:
        return parsed
    checked = _reparse_p1(result, RetirementExecutionResult, label=f"{lbl}.result")
    for target_name, result_name in _SUBJECT_RESULT_PARITY:
        _require_same_identity(
            getattr(parsed, target_name), getattr(checked, result_name),
            message=f"{lbl}.{target_name}: does not match retirement_execution_result.{result_name}",
        )
    return parsed


__all__ = [
    "RETIREMENT_ACTION",
    "RETIREMENT_BUCKET_COUNT",
    "RETIREMENT_DAG_SLOT",
    "RETIREMENT_EXECUTION_RESULT_SCHEMA",
    "RETIREMENT_HOUR_BUCKET_SCHEMA",
    "RETIREMENT_HOUR_MICROS",
    "RETIREMENT_MONITOR_HEARTBEAT_COUNT",
    "RETIREMENT_REQUIRED_GAP_COUNT",
    "RETIREMENT_SCHEMAS",
    "RETIREMENT_TARGET_KEYS",
    "RETIREMENT_TARGET_KIND",
    "RETIREMENT_VERIFICATION_RECORD_SCHEMA",
    "RETIREMENT_WINDOW_MICROS",
    "RetiredReadCallObservation",
    "RetirementExecutionResult",
    "RetirementHourBucket",
    "RetirementTarget",
    "RetirementVerificationRecord",
    "compute_retirement_bucket_window",
    "compute_retirement_coverage_end_utc",
    "validate_retirement_target_subject",
]
