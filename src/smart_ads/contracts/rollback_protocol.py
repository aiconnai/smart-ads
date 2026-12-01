"""Closed P1 rollback pre-state record and rollback test protocol contracts (Subprojeto 14, Wave 1A).

Pure contract layer: imports only stdlib ``collections.abc``, ``dataclasses``, ``types``, ``typing`` and
``smart_ads.contracts.*``. This module is the single source of the rollback schema constants, protocol
constants and shared pure helpers consumed by the later rollback waves.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final, Protocol, Self, TypeVar

from smart_ads.contracts.activation_reconciliation import (
    CONSUMER_REPOSITORY,
    RUN_CONTEXT_SCHEMA,
    require_literal_true,
    require_sha256,
    require_utc_micros,
)
from smart_ads.contracts.consumer import _CLOCK_ATTESTATION_SCHEMA, IbviAdsDelegationContract
from smart_ads.contracts.effects import (
    _P1EnvelopeBase,
    _safe_int,
    _split_p1_envelope,
    _strict_id,
    _strict_str,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, jcs_sha256
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, validate_hex40
from smart_ads.contracts.shadow_proof_set import (
    CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
    CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    SHADOW_ROUTING_TARGET,
    ShadowAcceptanceRecord,
    _parse_locator,
)
from smart_ads.contracts.shadow_proof_set import _require_literal_false as require_literal_false

_E = TypeVar("_E", bound="_RollbackEnvelopeBase")
_P = TypeVar("_P", bound="_ProbeBase")
_R = TypeVar("_R", bound="_ClosedRecord")

# --- schema constants (must match ADR_P1_DOMAIN_PREFIXES) ---------------------------------
ROLLBACK_PRESTATE_RECORD_SCHEMA: Final[str] = "smart_ads/rollback_prestate_record/v1"
ROLLBACK_TEST_PROTOCOL_SCHEMA: Final[str] = "smart_ads/rollback_test_protocol/v1"
ROLLBACK_TOGGLE_EVENT_SCHEMA: Final[str] = "smart_ads/rollback_toggle_event/v1"
FEATURE_FLAG_ACK_RECORD_SCHEMA: Final[str] = "smart_ads/feature_flag_ack_record/v1"
ROLLBACK_DRAIN_RECORD_SCHEMA: Final[str] = "smart_ads/rollback_drain_record/v1"
FEATURE_FLAG_READBACK_RECORD_SCHEMA: Final[str] = "smart_ads/feature_flag_readback_record/v1"
ROLLBACK_QUERY_LOG_SCHEMA: Final[str] = "smart_ads/rollback_query_log/v1"
ROLLBACK_TOGGLE_RESULT_SCHEMA: Final[str] = "smart_ads/rollback_toggle_result/v1"
ROLLBACK_TEST_RECEIPT_SCHEMA: Final[str] = "smart_ads/rollback_test_receipt/v1"
ROLLBACK_SCHEMAS: Final[tuple[str, ...]] = (
    ROLLBACK_PRESTATE_RECORD_SCHEMA, ROLLBACK_TEST_PROTOCOL_SCHEMA, ROLLBACK_TOGGLE_EVENT_SCHEMA,
    FEATURE_FLAG_ACK_RECORD_SCHEMA, ROLLBACK_DRAIN_RECORD_SCHEMA, FEATURE_FLAG_READBACK_RECORD_SCHEMA,
    ROLLBACK_QUERY_LOG_SCHEMA, ROLLBACK_TOGGLE_RESULT_SCHEMA, ROLLBACK_TEST_RECEIPT_SCHEMA,
)

# --- re-exported cross-schema constants (single source lives elsewhere in contracts/) -----
CLOCK_ATTESTATION_SCHEMA: Final[str] = _CLOCK_ATTESTATION_SCHEMA
IBVI_ADS_DELEGATION_CONTRACT_SCHEMA: Final[str] = IbviAdsDelegationContract.SCHEMA
SHADOW_ACCEPTANCE_RECORD_SCHEMA: Final[str] = ShadowAcceptanceRecord.SCHEMA

# --- protocol constants -------------------------------------------------------------------
ROLLBACK_MODES: Final[frozenset[str]] = frozenset({"rollback_test", "incident_rollback"})
PRESTATE_HEALTH_PROBE_TARGET: Final[str] = "legacy_fallback"
PRESTATE_HEALTHY_HTTP_STATUS: Final[int] = 200
GATEWAY_QUERY_COUNT: Final[int] = 200
LEGACY_QUERY_COUNT: Final[int] = 400
ACTIVE_DISPATCH_MS: Final[int] = 60_000
DISPATCH_RATE_RPS: Final[int] = 10
MAX_TRANSITION_DURATION_MS: Final[int] = 500
MAX_LOG_ENTRIES: Final[int] = 1000
MIN_DISPATCH_GAP_MS: Final[int] = 50
MAX_DISPATCH_GAP_MS: Final[int] = 150


# --- shared pure helpers ------------------------------------------------------------------
def sort_key_utf8(item: str) -> bytes:
    """Raw UTF-8 byte sort key shared by every rollback id ordering rule."""
    return item.encode("utf-8")


def require_rollback_mode(value: object, *, field_name: str) -> str:
    """Exact ``str`` member of `ROLLBACK_MODES`."""
    checked = _strict_str(value, field_name=field_name)
    if checked not in ROLLBACK_MODES:
        raise ClosedValidationError(f"{field_name}: expected one of {sorted(ROLLBACK_MODES)!r}, got {checked!r}")
    return checked


def utc_iso_to_epoch_ms(ts: object, *, field_name: str) -> int:
    """Canonical UTC timestamp converted to exact epoch milliseconds (sub-millisecond digits forbidden)."""
    micros = require_utc_micros(ts, field_name=field_name)
    if micros % 1000 != 0:
        raise ClosedValidationError(f"{field_name}: timestamp must have whole-millisecond precision, got {ts!r}")
    return micros // 1000


def sorted_unique_ids(
    values: object, *, field_name: str, exact_len: int | None = None, min_len: int = 1
) -> tuple[str, ...]:
    """List/tuple of strict ids, strictly ascending (hence unique) by raw UTF-8 bytes."""
    if not isinstance(values, (list, tuple)):
        raise ClosedValidationError(f"{field_name}: expected list or tuple of ids, got {type(values).__name__}")
    ids = tuple(_strict_id(item, field_name=f"{field_name}[{idx}]") for idx, item in enumerate(values))
    for idx in range(1, len(ids)):
        if sort_key_utf8(ids[idx - 1]) >= sort_key_utf8(ids[idx]):
            raise ClosedValidationError(
                f"{field_name}[{idx}]: ids must be unique and strictly ascending by raw UTF-8 bytes"
            )
    if exact_len is not None and len(ids) != exact_len:
        raise ClosedValidationError(f"{field_name}: expected exactly {exact_len} ids, got {len(ids)}")
    if len(ids) < min_len:
        raise ClosedValidationError(f"{field_name}: expected at least {min_len} ids, got {len(ids)}")
    return ids


def jcs_id_set_digest(ids: tuple[str, ...]) -> str:
    """``sha256:`` digest of the RFC 8785 JSON array of ``ids`` (order-preserving)."""
    return jcs_sha256(list(ids))


def _require_exact_int(value: object, *, expected: int, field_name: str) -> int:
    if _safe_int(value, field_name=field_name) != expected:
        raise ClosedValidationError(f"{field_name}: expected exactly {expected}, got {value!r}")
    return expected


def _require_exact_str(value: object, *, expected: str, field_name: str) -> str:
    if _strict_str(value, field_name=field_name) != expected:
        raise ClosedValidationError(f"{field_name}: expected {expected!r}, got {value!r}")
    return expected


def _require_json_array(value: object, *, field_name: str) -> list[Any]:
    if type(value) is not list:
        raise ClosedValidationError(f"{field_name}: expected JSON array")
    return value


class _ClosedRecord(Protocol):
    """Closed nested record: exact-key ``from_dict(data, label=...)`` and ``to_dict()``."""

    def to_dict(self) -> dict[str, Any]: ...

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> Self: ...


# --- closed nested probes -----------------------------------------------------------------
class _ProbeBase(_SubjectBase):
    """Closed nested probe: exact `KEYS`, `to_dict()` over fields, `from_dict()` with typed clock locator."""
    __slots__ = ()
    KEYS: ClassVar[frozenset[str]]
    _LABEL: ClassVar[str]

    @classmethod
    def from_dict(cls: type[_P], data: object, *, label: str | None = None) -> _P:
        lbl = label or cls._LABEL
        m = require_exact_keys(data, cls.KEYS, label=lbl)
        kwargs: dict[str, Any] = dict(m)
        kwargs["probe_clock_attestation_locator"] = _parse_locator(
            m["probe_clock_attestation_locator"], field_name=f"{lbl}.probe_clock_attestation_locator",
            expected_type=CLOCK_ATTESTATION_SCHEMA,
        )
        return cls(**kwargs)

    def _validate_probe_clock(self) -> int:
        label = self._LABEL
        _typed_locator(
            getattr(self, "probe_clock_attestation_locator"),
            field_name=f"{label}.probe_clock_attestation_locator", expected_type=CLOCK_ATTESTATION_SCHEMA,
        )
        return require_utc_micros(getattr(self, "probed_at_utc"), field_name=f"{label}.probed_at_utc")


@dataclass(frozen=True, slots=True)
class PrestateFlagProbe(_ProbeBase):
    """Closed pre-state feature-flag readback probe (flag observed enabled on `/ibvi-ads`)."""
    KEYS: ClassVar[frozenset[str]] = frozenset(
        {"flag_key", "observed_enabled", "routing_target", "probed_at_utc", "probe_clock_attestation_locator"}
    )
    _LABEL: ClassVar[str] = "prestate_flag_probe"
    flag_key: str
    observed_enabled: bool
    routing_target: str
    probed_at_utc: str
    probe_clock_attestation_locator: ArtifactLocator

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.flag_key, field_name=f"{label}.flag_key")
        require_literal_true(self.observed_enabled, field_name=f"{label}.observed_enabled")
        _require_exact_str(self.routing_target, expected=SHADOW_ROUTING_TARGET, field_name=f"{label}.routing_target")
        self._validate_probe_clock()


@dataclass(frozen=True, slots=True)
class PrestateHealthProbe(_ProbeBase):
    """Closed pre-state legacy-fallback health probe (HTTP 200, healthy)."""
    KEYS: ClassVar[frozenset[str]] = frozenset(
        {"probe_target", "healthy", "http_status", "probe_latency_ms", "probed_at_utc", "probe_clock_attestation_locator"}
    )
    _LABEL: ClassVar[str] = "prestate_health_probe"
    probe_target: str
    healthy: bool
    http_status: int
    probe_latency_ms: int
    probed_at_utc: str
    probe_clock_attestation_locator: ArtifactLocator

    def __post_init__(self) -> None:
        label = self._LABEL
        _require_exact_str(self.probe_target, expected=PRESTATE_HEALTH_PROBE_TARGET, field_name=f"{label}.probe_target")
        require_literal_true(self.healthy, field_name=f"{label}.healthy")
        _require_exact_int(self.http_status, expected=PRESTATE_HEALTHY_HTTP_STATUS, field_name=f"{label}.http_status")
        _safe_int(self.probe_latency_ms, field_name=f"{label}.probe_latency_ms", minimum=0)
        self._validate_probe_clock()


def _reparse_record(value: object, cls: type[_R], *, field_name: str) -> _R:
    """Exact-type closed record re-validated from its own ``to_dict()`` (rejects subclasses and look-alikes)."""
    if not isinstance(value, cls) or type(value) is not cls:
        raise ClosedValidationError(f"{field_name}: expected {cls.__name__}, got {type(value).__name__}")
    return cls.from_dict(value.to_dict(), label=field_name)


# --- P1 envelopes -------------------------------------------------------------------------
class _RollbackEnvelopeBase(_P1EnvelopeBase):
    """Adds declarative nested-probe and id-list parsing to `_P1EnvelopeBase`."""
    __slots__ = ()
    _NESTED_FIELDS: ClassVar[Mapping[str, type[_ProbeBase]]] = MappingProxyType({})
    _ID_LIST_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _RECORD_LIST_FIELDS: ClassVar[Mapping[str, type[_ClosedRecord]]] = MappingProxyType({})

    @classmethod
    def from_dict(cls: type[_E], data: object, *, require_signed: bool = False) -> _E:
        label = cls._LABEL
        m, integrity = _split_p1_envelope(
            data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=label, require_signed=require_signed
        )
        kwargs = {key: cls._parse_core_field(key, m[key]) for key in sorted(cls.CORE_KEYS - {"$schema"})}
        return cls(**kwargs, integrity=integrity)

    @classmethod
    def _parse_core_field(cls, key: str, raw: object) -> object:
        field_name = f"{cls._LABEL}.{key}"
        if key in cls._LOCATOR_FIELDS:
            return _parse_locator(raw, field_name=field_name, expected_type=cls._LOCATOR_FIELDS[key])
        if key in cls._NESTED_FIELDS:
            return cls._NESTED_FIELDS[key].from_dict(raw, label=field_name)
        if key in cls._ID_LIST_FIELDS:
            return tuple(_require_json_array(raw, field_name=field_name))
        if key in cls._RECORD_LIST_FIELDS:
            record_cls = cls._RECORD_LIST_FIELDS[key]
            items = _require_json_array(raw, field_name=field_name)
            return tuple(record_cls.from_dict(item, label=f"{field_name}[{idx}]") for idx, item in enumerate(items))
        return raw

    def _validate_locators(self) -> None:
        for name, expected in self._LOCATOR_FIELDS.items():
            _typed_locator(getattr(self, name), field_name=f"{self._LABEL}.{name}", expected_type=expected)


@dataclass(frozen=True, slots=True)
class RollbackPrestateRecord(_RollbackEnvelopeBase):
    """Closed P1 `smart_ads/rollback_prestate_record/v1` envelope (14 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = ROLLBACK_PRESTATE_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator rollback_mode consumer_repository consumer_commit_sha"
        " consumer_deployment_readback_locator consumer_deployment_readback_digest"
        " consumer_feature_flag_contract_locator ibvi_ads_delegation_contract_locator routing_target"
        " flag_readback_probe fallback_health_probe recorded_at_utc clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "rollback_prestate_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "consumer_deployment_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
        "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
        "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _NESTED_FIELDS: ClassVar[Mapping[str, type[_ProbeBase]]] = MappingProxyType({
        "flag_readback_probe": PrestateFlagProbe,
        "fallback_health_probe": PrestateHealthProbe,
    })
    migration_run_context_locator: ArtifactLocator
    rollback_mode: str
    consumer_repository: str
    consumer_commit_sha: str
    consumer_deployment_readback_locator: ArtifactLocator
    consumer_deployment_readback_digest: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    routing_target: str
    flag_readback_probe: PrestateFlagProbe
    fallback_health_probe: PrestateHealthProbe
    recorded_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        self._validate_locators()
        require_rollback_mode(self.rollback_mode, field_name=f"{label}.rollback_mode")
        _require_exact_str(self.consumer_repository, expected=CONSUMER_REPOSITORY, field_name=f"{label}.consumer_repository")
        validate_hex40(
            _strict_str(self.consumer_commit_sha, field_name=f"{label}.consumer_commit_sha"),
            field_name=f"{label}.consumer_commit_sha",
        )
        require_sha256(self.consumer_deployment_readback_digest, field_name=f"{label}.consumer_deployment_readback_digest")
        _require_exact_str(self.routing_target, expected=SHADOW_ROUTING_TARGET, field_name=f"{label}.routing_target")
        recorded = require_utc_micros(self.recorded_at_utc, field_name=f"{label}.recorded_at_utc")
        self._validate_probes(label, recorded)
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _validate_probes(self, label: str, recorded: int) -> None:
        flag = _reparse_record(self.flag_readback_probe, PrestateFlagProbe, field_name=f"{label}.flag_readback_probe")
        health = _reparse_record(self.fallback_health_probe, PrestateHealthProbe, field_name=f"{label}.fallback_health_probe")
        if flag.routing_target != self.routing_target:
            raise ClosedValidationError(f"{label}.flag_readback_probe.routing_target: must equal routing_target")
        for name, probe in (("flag_readback_probe", flag), ("fallback_health_probe", health)):
            probed = require_utc_micros(probe.probed_at_utc, field_name=f"{label}.{name}.probed_at_utc")
            if probed > recorded:
                raise ClosedValidationError(f"{label}.{name}.probed_at_utc: must not be after recorded_at_utc")


@dataclass(frozen=True, slots=True)
class RollbackTestProtocol(_RollbackEnvelopeBase):
    """Closed P1 `smart_ads/rollback_test_protocol/v1` envelope (17 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = ROLLBACK_TEST_PROTOCOL_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator protocol_id prestate_record_locator flag_key routing_target"
        " gateway_query_count legacy_query_count expected_active_dispatch_ms expected_rate_per_second"
        " max_transition_duration_ms gateway_query_ids boundary_probe_ids legacy_query_ids"
        " precommitted_query_ids issued_at_utc valid_until_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "rollback_test_protocol"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "prestate_record_locator": ROLLBACK_PRESTATE_RECORD_SCHEMA,
    })
    _ID_LIST_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"gateway_query_ids", "boundary_probe_ids", "legacy_query_ids", "precommitted_query_ids"}
    )
    _EXACT_INTS: ClassVar[Mapping[str, int]] = MappingProxyType({
        "gateway_query_count": GATEWAY_QUERY_COUNT,
        "legacy_query_count": LEGACY_QUERY_COUNT,
        "expected_active_dispatch_ms": ACTIVE_DISPATCH_MS,
        "expected_rate_per_second": DISPATCH_RATE_RPS,
        "max_transition_duration_ms": MAX_TRANSITION_DURATION_MS,
    })
    migration_run_context_locator: ArtifactLocator
    protocol_id: str
    prestate_record_locator: ArtifactLocator
    flag_key: str
    routing_target: str
    gateway_query_count: int
    legacy_query_count: int
    expected_active_dispatch_ms: int
    expected_rate_per_second: int
    max_transition_duration_ms: int
    gateway_query_ids: tuple[str, ...]
    boundary_probe_ids: tuple[str, ...]
    legacy_query_ids: tuple[str, ...]
    precommitted_query_ids: tuple[str, ...]
    issued_at_utc: str
    valid_until_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        self._validate_locators()
        _strict_id(self.protocol_id, field_name=f"{label}.protocol_id")
        _strict_id(self.flag_key, field_name=f"{label}.flag_key")
        _require_exact_str(self.routing_target, expected=SHADOW_ROUTING_TARGET, field_name=f"{label}.routing_target")
        for name, expected in self._EXACT_INTS.items():
            _require_exact_int(getattr(self, name), expected=expected, field_name=f"{label}.{name}")
        self._validate_query_ids(label)
        issued = require_utc_micros(self.issued_at_utc, field_name=f"{label}.issued_at_utc")
        valid_until = require_utc_micros(self.valid_until_utc, field_name=f"{label}.valid_until_utc")
        if issued >= valid_until:
            raise ClosedValidationError(f"{label}: issued_at_utc must precede valid_until_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _validate_query_ids(self, label: str) -> None:
        gateway = sorted_unique_ids(
            self.gateway_query_ids, field_name=f"{label}.gateway_query_ids", exact_len=GATEWAY_QUERY_COUNT
        )
        boundary = sorted_unique_ids(self.boundary_probe_ids, field_name=f"{label}.boundary_probe_ids", min_len=1)
        legacy = sorted_unique_ids(
            self.legacy_query_ids, field_name=f"{label}.legacy_query_ids", exact_len=LEGACY_QUERY_COUNT
        )
        precommitted = sorted_unique_ids(self.precommitted_query_ids, field_name=f"{label}.precommitted_query_ids")
        if len(precommitted) > MAX_LOG_ENTRIES:
            raise ClosedValidationError(
                f"{label}.precommitted_query_ids: at most {MAX_LOG_ENTRIES} ids, got {len(precommitted)}"
            )
        gw_set, bp_set, lg_set = set(gateway), set(boundary), set(legacy)
        if gw_set & bp_set or gw_set & lg_set or bp_set & lg_set:
            raise ClosedValidationError(
                f"{label}: gateway_query_ids, boundary_probe_ids and legacy_query_ids must be pairwise disjoint"
            )
        if precommitted != tuple(sorted(gw_set | bp_set | lg_set, key=sort_key_utf8)):
            raise ClosedValidationError(
                f"{label}.precommitted_query_ids: must equal the sorted union of gateway, boundary and legacy ids"
            )
        for name, value in (
            ("gateway_query_ids", gateway), ("boundary_probe_ids", boundary),
            ("legacy_query_ids", legacy), ("precommitted_query_ids", precommitted),
        ):
            object.__setattr__(self, name, value)


__all__ = [
    "ACTIVE_DISPATCH_MS", "CLOCK_ATTESTATION_SCHEMA", "CONSUMER_DEPLOYMENT_READBACK_SCHEMA",
    "CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA", "CONSUMER_REPOSITORY", "DISPATCH_RATE_RPS",
    "FEATURE_FLAG_ACK_RECORD_SCHEMA", "FEATURE_FLAG_READBACK_RECORD_SCHEMA", "GATEWAY_QUERY_COUNT",
    "IBVI_ADS_DELEGATION_CONTRACT_SCHEMA", "LEGACY_QUERY_COUNT", "MAX_DISPATCH_GAP_MS", "MAX_LOG_ENTRIES",
    "MAX_TRANSITION_DURATION_MS", "MIN_DISPATCH_GAP_MS", "PRESTATE_HEALTHY_HTTP_STATUS",
    "PRESTATE_HEALTH_PROBE_TARGET", "PrestateFlagProbe", "PrestateHealthProbe", "ROLLBACK_DRAIN_RECORD_SCHEMA",
    "ROLLBACK_MODES", "ROLLBACK_PRESTATE_RECORD_SCHEMA", "ROLLBACK_QUERY_LOG_SCHEMA", "ROLLBACK_SCHEMAS",
    "ROLLBACK_TEST_PROTOCOL_SCHEMA", "ROLLBACK_TEST_RECEIPT_SCHEMA", "ROLLBACK_TOGGLE_EVENT_SCHEMA",
    "ROLLBACK_TOGGLE_RESULT_SCHEMA", "RUN_CONTEXT_SCHEMA", "RollbackPrestateRecord", "RollbackTestProtocol",
    "SHADOW_ACCEPTANCE_RECORD_SCHEMA", "SHADOW_ROUTING_TARGET", "jcs_id_set_digest", "require_literal_false",
    "require_literal_true", "require_rollback_mode", "require_sha256", "require_utc_micros", "sort_key_utf8",
    "sorted_unique_ids", "utc_iso_to_epoch_ms",
]
