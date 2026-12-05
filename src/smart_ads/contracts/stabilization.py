"""Closed post-cutover 336-hour stabilization bucket and completion contracts (S16 Wave 1A; ADR-0001 §§11.3, 12.7)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final, TypeVar

from smart_ads.contracts.activation_reconciliation import (
    RUN_CONTEXT_SCHEMA,
    _require_strict_bool,
    require_sha256,
)
from smart_ads.contracts.effects import (
    EffectProof,
    _safe_int,
    _split_p1_envelope,
    _strict_id,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
    sort_artifact_locators,
)
from smart_ads.contracts.gate4_cutover import (
    CUTOVER_EXECUTION_RESULT_SCHEMA,
    CUTOVER_ROUTING_TARGET,
    _Gate4EnvelopeBase,
    _micros_to_utc6,
    _utc6_micros,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256, p1_content_digest
from smart_ads.contracts.rollback_protocol import (
    CLOCK_ATTESTATION_SCHEMA,
    CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    _require_exact_int,
    _require_exact_str,
    _reparse_record,
    sort_key_utf8,
)
from smart_ads.contracts.scalars import ClosedValidationError, parse_timestamp_utc_micros, require_exact_keys, require_mapping, validate_envelope_timestamp_utc, validate_sha256_prefixed
from smart_ads.contracts.shadow_proof_set import _parse_locator

_R = TypeVar("_R")
_E = TypeVar("_E", bound="_StabilizationEnvelopeBase")

STABILIZATION_HOUR_BUCKET_SCHEMA: Final[str] = "smart_ads/stabilization_hour_bucket/v1"
STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA: Final[str] = (
    "smart_ads/stabilization_period_completion_record/v1"
)
STABILIZATION_SCHEMAS: Final[tuple[str, ...]] = (
    STABILIZATION_HOUR_BUCKET_SCHEMA,
    STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA,
)
STABILIZATION_BUCKET_COUNT: Final[int] = 336
STABILIZATION_REQUIRED_GAP_COUNT: Final[int] = 0
STABILIZATION_HOUR_MICROS: Final[int] = 3_600_000_000
STABILIZATION_WINDOW_MICROS: Final[int] = STABILIZATION_BUCKET_COUNT * STABILIZATION_HOUR_MICROS
STABILIZATION_SLO_DENOMINATOR: Final[int] = 100_000
STABILIZATION_SLO_MAX_ERROR_RATE_PPM: Final[int] = 10
MONITOR_HEARTBEAT_STATUSES: Final[frozenset[str]] = frozenset({"healthy", "degraded", "unhealthy"})
_INC_CP_SCHEMA: Final[str] = "smart_ads/incident_event_stream_checkpoint/v1"
_INC_CP_KEYS: Final[frozenset[str]] = frozenset(
    "$schema checkpoint_id migration_run_context_locator cutover_execution_result_locator cutover_execution_result_digest"
    " coverage_start_at_utc coverage_end_at_utc stream_head_at_utc clock_attestation_locator observed_incident_rollback_locators event_stream_digest".split()
)
_INC_CP_OBS_SCHEMAS: Final[frozenset[str]] = frozenset({
    EffectProof.SCHEMA, "smart_ads/incident_rollback_result/v1", "smart_ads/incident_rollback_receipt/v1",
})
_FLAG_EVIDENCE_COUNT: Final[int] = 2


def compute_stabilization_bucket_window(effective_cutover_at_utc: str, bucket_index: int) -> tuple[str, str]:
    """Return exact relative `[start, end)` UTC-6 strings for `bucket_index` (no civil-hour rounding)."""
    if type(bucket_index) is not int or not (0 <= bucket_index < STABILIZATION_BUCKET_COUNT):
        raise ClosedValidationError(
            f"bucket_index: expected int in [0, {STABILIZATION_BUCKET_COUNT - 1}], got {bucket_index!r}"
        )
    cutover_us = _utc6_micros(effective_cutover_at_utc, field_name="effective_cutover_at_utc")
    start_us = cutover_us + bucket_index * STABILIZATION_HOUR_MICROS
    return _micros_to_utc6(start_us), _micros_to_utc6(start_us + STABILIZATION_HOUR_MICROS)


def compute_stabilization_coverage_end_utc(effective_cutover_at_utc: str) -> str:
    """Return exact end UTC-6 timestamp `effective_cutover_at_utc + 336h`."""
    cutover_us = _utc6_micros(effective_cutover_at_utc, field_name="effective_cutover_at_utc")
    return _micros_to_utc6(cutover_us + STABILIZATION_WINDOW_MICROS)


def is_error_rate_below_slo(error_count: int, gateway_query_count: int) -> bool:
    """Exact integer predicate for `error_rate < 0.001%` (`1 / 100_000`), requiring `gateway_query_count > 0`."""
    gw = _safe_int(gateway_query_count, field_name="gateway_query_count", minimum=0)
    err = _safe_int(error_count, field_name="error_count", minimum=0)
    return gw > 0 and err <= gw and err * STABILIZATION_SLO_DENOMINATOR < gw


class _ClockedRecordBase(_SubjectBase):
    """Shared nested record parser tying a sub-object to its `clock_attestation_locator`."""
    __slots__ = ()
    KEYS: ClassVar[frozenset[str]]
    _LABEL: ClassVar[str]

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> Any:
        lbl = label or cls._LABEL
        m = require_exact_keys(data, cls.KEYS, label=lbl)
        return cls(**{
            **m,
            "clock_attestation_locator": _parse_locator(
                m["clock_attestation_locator"],
                field_name=f"{lbl}.clock_attestation_locator",
                expected_type=CLOCK_ATTESTATION_SCHEMA,
            ),
        })


@dataclass(frozen=True, slots=True)
class FlagRoutingObservation(_ClockedRecordBase):
    """Independent post-cutover feature-flag and routing observation within one bucket (6 keys)."""
    KEYS: ClassVar[frozenset[str]] = frozenset({
        "source_ref", "observed_flag_key", "observed_flag_enabled",
        "observed_routing_target", "observed_at_utc", "clock_attestation_locator",
    })
    _LABEL: ClassVar[str] = "flag_routing_observation"
    source_ref: str
    observed_flag_key: str
    observed_flag_enabled: bool
    observed_routing_target: str
    observed_at_utc: str
    clock_attestation_locator: ArtifactLocator

    def __post_init__(self) -> None:
        lbl = self._LABEL
        for attr in ("source_ref", "observed_flag_key", "observed_routing_target"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        _require_strict_bool(self.observed_flag_enabled, field_name=f"{lbl}.observed_flag_enabled")
        _utc6_micros(self.observed_at_utc, field_name=f"{lbl}.observed_at_utc")
        _typed_locator(
            self.clock_attestation_locator,
            field_name=f"{lbl}.clock_attestation_locator",
            expected_type=CLOCK_ATTESTATION_SCHEMA,
        )


@dataclass(frozen=True, slots=True)
class MonitorHeartbeat(_ClockedRecordBase):
    """Post-cutover independent monitor heartbeat observation (5 keys)."""
    KEYS: ClassVar[frozenset[str]] = frozenset({
        "monitor_ref", "healthy", "status_code", "heartbeat_at_utc", "clock_attestation_locator",
    })
    _LABEL: ClassVar[str] = "monitor_heartbeat"
    monitor_ref: str
    healthy: bool
    status_code: str
    heartbeat_at_utc: str
    clock_attestation_locator: ArtifactLocator

    def __post_init__(self) -> None:
        lbl = self._LABEL
        _strict_id(self.monitor_ref, field_name=f"{lbl}.monitor_ref")
        _require_strict_bool(self.healthy, field_name=f"{lbl}.healthy")
        if type(self.status_code) is not str or self.status_code not in MONITOR_HEARTBEAT_STATUSES:
            raise ClosedValidationError(f"{lbl}.status_code: invalid status {self.status_code!r}")
        if self.healthy != (self.status_code == "healthy"):
            raise ClosedValidationError(f"{lbl}.healthy: must match status_code == 'healthy'")
        _utc6_micros(self.heartbeat_at_utc, field_name=f"{lbl}.heartbeat_at_utc")
        _typed_locator(
            self.clock_attestation_locator,
            field_name=f"{lbl}.clock_attestation_locator",
            expected_type=CLOCK_ATTESTATION_SCHEMA,
        )


def _coerce_record(value: object, cls: Any, *, field_name: str) -> Any:
    if isinstance(value, Mapping):
        return cls.from_dict(value, label=field_name)
    return _reparse_record(value, cls, field_name=field_name)


class _StabilizationEnvelopeBase(_Gate4EnvelopeBase):
    """Adds closed nested record / record-tuple parsing over `_Gate4EnvelopeBase`."""
    __slots__ = ()
    _NESTED_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({})
    _RECORD_LIST_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({})
    _TYPED_LOCATOR_LISTS: ClassVar[Mapping[str, str]] = MappingProxyType({})

    @classmethod
    def from_dict(cls: type[_E], data: object, *, require_signed: bool = False) -> _E:
        lbl = cls._LABEL
        m, integrity = _split_p1_envelope(
            data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=lbl, require_signed=require_signed
        )
        kw: dict[str, Any] = {}
        for key in sorted(cls.CORE_KEYS - {"$schema"}):
            fn = f"{lbl}.{key}"
            if key in cls._LOCATOR_FIELDS:
                kw[key] = _parse_locator(m[key], field_name=fn, expected_type=cls._LOCATOR_FIELDS[key])
            elif key in cls._TYPED_LOCATOR_LISTS:
                if type(m[key]) is not list:
                    raise ClosedValidationError(f"{fn}: expected JSON array")
                exp_t = cls._TYPED_LOCATOR_LISTS[key]
                kw[key] = tuple(_parse_locator(item, field_name=f"{fn}[{idx}]", expected_type=exp_t) for idx, item in enumerate(m[key]))
            elif key in cls._NESTED_FIELDS:
                kw[key] = cls._NESTED_FIELDS[key].from_dict(m[key], label=fn)
            elif key in cls._RECORD_LIST_FIELDS:
                if type(m[key]) is not list:
                    raise ClosedValidationError(f"{fn}: expected JSON array")
                rec_cls = cls._RECORD_LIST_FIELDS[key]
                kw[key] = tuple(rec_cls.from_dict(item, label=f"{fn}[{idx}]") for idx, item in enumerate(m[key]))
            else:
                kw[key] = m[key]
        return cls(**kw, integrity=integrity)


@dataclass(frozen=True, slots=True)
class StabilizationHourBucket(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/stabilization_hour_bucket/v1` (25 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = STABILIZATION_HOUR_BUCKET_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema bucket_id migration_run_context_locator cutover_execution_result_locator"
        " cutover_execution_result_digest tripartite_cutover_digest consumer_feature_flag_contract_locator"
        " ibvi_ads_delegation_contract_locator flag_key routing_target effective_cutover_at_utc bucket_index"
        " bucket_start_at_utc bucket_end_at_utc gateway_query_count error_count slo_max_error_rate_ppm"
        " expected_baseline_query_count baseline_source_ref telemetry_source_ref flag_routing_evidence"
        " monitor_heartbeat slo_met evaluated_at_utc clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "stabilization_hour_bucket"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "cutover_execution_result_locator": CUTOVER_EXECUTION_RESULT_SCHEMA,
        "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
        "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _NESTED_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({"monitor_heartbeat": MonitorHeartbeat})
    _RECORD_LIST_FIELDS: ClassVar[Mapping[str, Any]] = MappingProxyType({"flag_routing_evidence": FlagRoutingObservation})

    bucket_id: str
    migration_run_context_locator: ArtifactLocator
    cutover_execution_result_locator: ArtifactLocator
    cutover_execution_result_digest: str
    tripartite_cutover_digest: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    flag_key: str
    routing_target: str
    effective_cutover_at_utc: str
    bucket_index: int
    bucket_start_at_utc: str
    bucket_end_at_utc: str
    gateway_query_count: int
    error_count: int
    slo_max_error_rate_ppm: int
    expected_baseline_query_count: int
    baseline_source_ref: str
    telemetry_source_ref: str
    flag_routing_evidence: tuple[FlagRoutingObservation, ...]
    monitor_heartbeat: MonitorHeartbeat
    slo_met: bool
    evaluated_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        for attr in ("bucket_id", "flag_key", "routing_target", "baseline_source_ref", "telemetry_source_ref"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        cutover_dig = require_sha256(self.cutover_execution_result_digest, field_name=f"{lbl}.cutover_execution_result_digest")
        if cutover_dig != self.cutover_execution_result_locator.content_digest:
            raise ClosedValidationError(f"{lbl}.cutover_execution_result_digest: must equal locator.content_digest")
        require_sha256(self.tripartite_cutover_digest, field_name=f"{lbl}.tripartite_cutover_digest")
        start_str, end_str = compute_stabilization_bucket_window(self.effective_cutover_at_utc, self.bucket_index)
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
        err = _safe_int(self.error_count, field_name=f"{lbl}.error_count", minimum=0)
        if err > gw:
            raise ClosedValidationError(f"{lbl}.error_count: exceeds gateway_query_count")
        _require_exact_int(self.slo_max_error_rate_ppm, expected=STABILIZATION_SLO_MAX_ERROR_RATE_PPM, field_name=f"{lbl}.slo_max_error_rate_ppm")
        _safe_int(self.expected_baseline_query_count, field_name=f"{lbl}.expected_baseline_query_count", minimum=1)
        obs = self._validate_observations(lbl, start_us, end_us)
        hb = _coerce_record(self.monitor_heartbeat, MonitorHeartbeat, field_name=f"{lbl}.monitor_heartbeat")
        hb_us = _utc6_micros(hb.heartbeat_at_utc, field_name=f"{lbl}.monitor_heartbeat.heartbeat_at_utc")
        if not start_us <= hb_us < end_us:
            raise ClosedValidationError(f"{lbl}.monitor_heartbeat.heartbeat_at_utc: outside [bucket_start, bucket_end)")
        object.__setattr__(self, "monitor_heartbeat", hb)
        _require_strict_bool(self.slo_met, field_name=f"{lbl}.slo_met")
        expected = self._recomputed_slo_met(obs, hb)
        if self.slo_met is not expected:
            raise ClosedValidationError(f"{lbl}.slo_met: asserted {self.slo_met} != recomputed {expected}")

    def _validate_observations(self, lbl: str, start_us: int, end_us: int) -> tuple[FlagRoutingObservation, ...]:
        raw = self.flag_routing_evidence
        if not isinstance(raw, (list, tuple)) or len(raw) != _FLAG_EVIDENCE_COUNT:
            raise ClosedValidationError(f"{lbl}.flag_routing_evidence: expected exact pair of 2 observations")
        obs = tuple(_coerce_record(item, FlagRoutingObservation, field_name=f"{lbl}.flag_routing_evidence[{idx}]") for idx, item in enumerate(raw))
        if sort_key_utf8(obs[0].source_ref) >= sort_key_utf8(obs[1].source_ref):
            raise ClosedValidationError(f"{lbl}.flag_routing_evidence: source_ref must be pairwise distinct and ascending")
        for idx, item in enumerate(obs):
            obs_us = _utc6_micros(item.observed_at_utc, field_name=f"{lbl}.flag_routing_evidence[{idx}].observed_at_utc")
            if not start_us <= obs_us < end_us:
                raise ClosedValidationError(f"{lbl}.flag_routing_evidence[{idx}].observed_at_utc: outside [bucket_start, bucket_end)")
        object.__setattr__(self, "flag_routing_evidence", obs)
        return obs

    def _recomputed_slo_met(self, obs: tuple[FlagRoutingObservation, ...], hb: MonitorHeartbeat) -> bool:
        return (
            is_error_rate_below_slo(self.error_count, self.gateway_query_count)
            and hb.healthy is True
            and all(
                o.observed_flag_enabled is True
                and o.observed_flag_key == self.flag_key
                and o.observed_routing_target == self.routing_target
                for o in obs
            )
        )


@dataclass(frozen=True, slots=True)
class StabilizationPeriodCompletionRecord(_StabilizationEnvelopeBase):
    """Closed P1 `smart_ads/stabilization_period_completion_record/v1` (19 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema completion_id migration_run_context_locator cutover_effect_proof_locator"
        " cutover_execution_result_locator cutover_execution_result_digest tripartite_cutover_digest"
        " consumer_feature_flag_contract_locator ibvi_ads_delegation_contract_locator flag_key routing_target"
        " effective_cutover_at_utc coverage_start_at_utc coverage_end_at_utc bucket_locators bucket_count"
        " gap_count completed_at_utc clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "stabilization_period_completion_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "cutover_effect_proof_locator": EffectProof.SCHEMA,
        "cutover_execution_result_locator": CUTOVER_EXECUTION_RESULT_SCHEMA,
        "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
        "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _TYPED_LOCATOR_LISTS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "bucket_locators": STABILIZATION_HOUR_BUCKET_SCHEMA,
    })

    completion_id: str
    migration_run_context_locator: ArtifactLocator
    cutover_effect_proof_locator: ArtifactLocator
    cutover_execution_result_locator: ArtifactLocator
    cutover_execution_result_digest: str
    tripartite_cutover_digest: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    flag_key: str
    routing_target: str
    effective_cutover_at_utc: str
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
        for attr in ("completion_id", "flag_key"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        _require_exact_str(self.routing_target, expected=CUTOVER_ROUTING_TARGET, field_name=f"{lbl}.routing_target")
        cutover_dig = require_sha256(self.cutover_execution_result_digest, field_name=f"{lbl}.cutover_execution_result_digest")
        if cutover_dig != self.cutover_execution_result_locator.content_digest:
            raise ClosedValidationError(f"{lbl}.cutover_execution_result_digest: must equal locator.content_digest")
        require_sha256(self.tripartite_cutover_digest, field_name=f"{lbl}.tripartite_cutover_digest")
        cutover_us = _utc6_micros(self.effective_cutover_at_utc, field_name=f"{lbl}.effective_cutover_at_utc")
        _require_exact_str(self.coverage_start_at_utc, expected=self.effective_cutover_at_utc, field_name=f"{lbl}.coverage_start_at_utc")
        exp_end = compute_stabilization_coverage_end_utc(self.effective_cutover_at_utc)
        _require_exact_str(self.coverage_end_at_utc, expected=exp_end, field_name=f"{lbl}.coverage_end_at_utc")
        end_us = _utc6_micros(exp_end, field_name=f"{lbl}.coverage_end_at_utc")
        if _utc6_micros(self.completed_at_utc, field_name=f"{lbl}.completed_at_utc") < max(cutover_us, end_us):
            raise ClosedValidationError(f"{lbl}.completed_at_utc: must not precede coverage_end_at_utc")
        _require_exact_int(self.bucket_count, expected=STABILIZATION_BUCKET_COUNT, field_name=f"{lbl}.bucket_count")
        _require_exact_int(self.gap_count, expected=STABILIZATION_REQUIRED_GAP_COUNT, field_name=f"{lbl}.gap_count")
        raw_locs = self.bucket_locators
        if not isinstance(raw_locs, (list, tuple)) or len(raw_locs) != STABILIZATION_BUCKET_COUNT:
            raise ClosedValidationError(f"{lbl}.bucket_locators: expected exact tuple of {STABILIZATION_BUCKET_COUNT} locators")
        buckets = tuple(_typed_locator(loc, field_name=f"{lbl}.bucket_locators[{idx}]", expected_type=STABILIZATION_HOUR_BUCKET_SCHEMA)
                        for idx, loc in enumerate(raw_locs))
        if len({canonicalize_jcs(b.to_dict()) for b in buckets}) != STABILIZATION_BUCKET_COUNT:
            raise ClosedValidationError(f"{lbl}.bucket_locators: duplicate bucket locator")
        object.__setattr__(self, "bucket_locators", buckets)
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)


def _cp_loc(val: object, expected_type: str | None, *, field_name: str) -> ArtifactLocator:
    return _typed_locator(val, field_name=field_name, expected_type=expected_type) if isinstance(val, ArtifactLocator) else ArtifactLocator.from_dict(val, expected_type=expected_type)


def _parse_incident_event_stream_checkpoint(
    data: object, *, require_signed: bool = False,
) -> tuple[dict[str, Any], ArtifactLocator, ArtifactLocator, ArtifactLocator, tuple[ArtifactLocator, ...]]:
    lbl = "incident_event_stream_checkpoint"
    raw = require_mapping(data, label=lbl)
    require_exact_keys(raw, _INC_CP_KEYS | ({"integrity"} if ("integrity" in raw or require_signed) else set()), label=lbl)
    if raw["$schema"] != _INC_CP_SCHEMA:
        raise ClosedValidationError(f"{lbl}.$schema: expected {_INC_CP_SCHEMA!r}")
    _strict_id(raw["checkpoint_id"], field_name=f"{lbl}.checkpoint_id")
    if "integrity" in raw or require_signed:
        integ = P1Integrity.from_dict(raw.get("integrity"), require_signed=require_signed)
        if integ.is_signed and integ.content_digest != p1_content_digest(raw):
            raise ClosedValidationError(f"{lbl}.integrity.content_digest: mismatch")
    run_loc = _cp_loc(raw["migration_run_context_locator"], RUN_CONTEXT_SCHEMA, field_name=f"{lbl}.migration_run_context_locator")
    cut_loc = _cp_loc(raw["cutover_execution_result_locator"], CUTOVER_EXECUTION_RESULT_SCHEMA, field_name=f"{lbl}.cutover_execution_result_locator")
    if raw["cutover_execution_result_digest"] != cut_loc.content_digest:
        raise ClosedValidationError(f"{lbl}.cutover_execution_result_digest: must equal locator.content_digest")
    clk_loc = _cp_loc(raw["clock_attestation_locator"], CLOCK_ATTESTATION_SCHEMA, field_name=f"{lbl}.clock_attestation_locator")
    for k in ("coverage_start_at_utc", "coverage_end_at_utc", "stream_head_at_utc"):
        validate_envelope_timestamp_utc(raw[k], field_name=f"{lbl}.{k}")
    cs = parse_timestamp_utc_micros(raw["coverage_start_at_utc"], field_name=f"{lbl}.coverage_start_at_utc", allow_whole_seconds=True)
    ce = parse_timestamp_utc_micros(raw["coverage_end_at_utc"], field_name=f"{lbl}.coverage_end_at_utc", allow_whole_seconds=True)
    sh = parse_timestamp_utc_micros(raw["stream_head_at_utc"], field_name=f"{lbl}.stream_head_at_utc", allow_whole_seconds=True)
    if not (cs < ce <= sh):
        raise ClosedValidationError(f"{lbl}: expected coverage_start_at_utc < coverage_end_at_utc <= stream_head_at_utc")
    raw_obs = raw["observed_incident_rollback_locators"]
    if not isinstance(raw_obs, (list, tuple)):
        raise ClosedValidationError(f"{lbl}.observed_incident_rollback_locators: expected array")
    parsed_obs = [_cp_loc(x, None, field_name=f"{lbl}.obs[{i}]") for i, x in enumerate(raw_obs)]
    if any(x.artifact_type not in _INC_CP_OBS_SCHEMAS for x in parsed_obs):
        raise ClosedValidationError(f"{lbl}.observed_incident_rollback_locators: unsupported artifact_type")
    cp_obs = sort_artifact_locators(parsed_obs, allow_empty=True, field_name=f"{lbl}.observed_incident_rollback_locators")
    if [canonicalize_jcs(x.to_dict()) for x in parsed_obs] != [canonicalize_jcs(x.to_dict()) for x in cp_obs]:
        raise ClosedValidationError(f"{lbl}.observed_incident_rollback_locators: unsorted or duplicate locator")
    exp_dig = jcs_sha256({"migration_run_context_locator": run_loc.to_dict(), "cutover_execution_result_locator": cut_loc.to_dict(), "coverage_start_at_utc": raw["coverage_start_at_utc"], "coverage_end_at_utc": raw["coverage_end_at_utc"], "observed_incident_rollback_locators": [x.to_dict() for x in cp_obs]})
    if validate_sha256_prefixed(raw["event_stream_digest"], field_name=f"{lbl}.event_stream_digest") != exp_dig:
        raise ClosedValidationError(f"{lbl}.event_stream_digest: mismatch")
    return dict(raw), run_loc, cut_loc, clk_loc, cp_obs


__all__ = [
    "MONITOR_HEARTBEAT_STATUSES",
    "STABILIZATION_BUCKET_COUNT",
    "STABILIZATION_HOUR_BUCKET_SCHEMA",
    "STABILIZATION_HOUR_MICROS",
    "STABILIZATION_PERIOD_COMPLETION_RECORD_SCHEMA",
    "STABILIZATION_REQUIRED_GAP_COUNT",
    "STABILIZATION_SCHEMAS",
    "STABILIZATION_SLO_DENOMINATOR",
    "STABILIZATION_SLO_MAX_ERROR_RATE_PPM",
    "STABILIZATION_WINDOW_MICROS",
    "FlagRoutingObservation",
    "MonitorHeartbeat",
    "StabilizationHourBucket",
    "StabilizationPeriodCompletionRecord",
    "compute_stabilization_bucket_window",
    "compute_stabilization_coverage_end_utc",
    "is_error_rate_below_slo",
]
