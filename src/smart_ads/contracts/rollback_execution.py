"""Closed P1 rollback query log, toggle result, test receipt and `rollback_target` subject (Subprojeto 14, Wave 1C).

Pure contract layer: imports only stdlib ``collections.abc``, ``dataclasses``, ``types``, ``typing`` and
``smart_ads.contracts.*``. Every schema/protocol constant and shared helper is reused from
`smart_ads.contracts.rollback_protocol` (the single source); nothing is redefined here.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import _require_strict_bool
from smart_ads.contracts.effects import (
    EffectProof,
    _require_locator_digest_pair,
    _reparse_p1,
    _safe_int,
    _strict_id,
    _strict_str,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.rollback_protocol import (
    ACTIVE_DISPATCH_MS,
    CLOCK_ATTESTATION_SCHEMA,
    CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
    CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    CONSUMER_REPOSITORY,
    DISPATCH_RATE_RPS,
    FEATURE_FLAG_ACK_RECORD_SCHEMA,
    FEATURE_FLAG_READBACK_RECORD_SCHEMA,
    GATEWAY_QUERY_COUNT,
    IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    LEGACY_QUERY_COUNT,
    MAX_LOG_ENTRIES,
    MAX_TRANSITION_DURATION_MS,
    ROLLBACK_DRAIN_RECORD_SCHEMA,
    ROLLBACK_PRESTATE_RECORD_SCHEMA,
    ROLLBACK_QUERY_LOG_SCHEMA,
    ROLLBACK_TEST_PROTOCOL_SCHEMA,
    ROLLBACK_TEST_RECEIPT_SCHEMA,
    ROLLBACK_TOGGLE_EVENT_SCHEMA,
    ROLLBACK_TOGGLE_RESULT_SCHEMA,
    RUN_CONTEXT_SCHEMA,
    SHADOW_ACCEPTANCE_RECORD_SCHEMA,
    SHADOW_ROUTING_TARGET,
    _require_exact_int,
    _require_exact_str,
    _reparse_record,
    _RollbackEnvelopeBase,
    require_literal_false,
    require_rollback_mode,
    require_sha256,
    sort_key_utf8,
    utc_iso_to_epoch_ms,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, require_mapping, validate_hex40
from smart_ads.contracts.shadow_proof_set import _parse_locator

# --- execution constants (new in this wave; not defined elsewhere) ------------------------
ROLLBACK_QUERY_ROUTES: Final[frozenset[str]] = frozenset({"gateway", "legacy"})
ROLLBACK_QUERY_STATUSES: Final[frozenset[str]] = frozenset({"ok", "error", "timeout"})
ROLLBACK_TARGET_SUBJECT_KIND: Final[str] = "rollback_target"
ROLLBACK_TARGET_SUBJECT_KEYS: Final[frozenset[str]] = frozenset({
    "subject_kind", "migration_run_context_locator", "shadow_acceptance_locator", "rollback_test_protocol_locator",
    "rollback_prestate_locator", "consumer_deployment_readback_locator", "consumer_deployment_readback_digest",
    "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "consumer_repository",
    "consumer_commit_sha", "routing_target",
})
_SUBJECT_LOCATOR_TYPES: Final[Mapping[str, str]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "shadow_acceptance_locator": SHADOW_ACCEPTANCE_RECORD_SCHEMA,
    "rollback_test_protocol_locator": ROLLBACK_TEST_PROTOCOL_SCHEMA,
    "rollback_prestate_locator": ROLLBACK_PRESTATE_RECORD_SCHEMA,
    "consumer_deployment_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
    "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
})
# subject member -> `RollbackToggleResult` field carrying the same identity
_SUBJECT_TOGGLE_PARITY: Final[Mapping[str, str]] = MappingProxyType({
    "migration_run_context_locator": "migration_run_context_locator",
    "rollback_test_protocol_locator": "rollback_protocol_locator",
    "consumer_deployment_readback_locator": "consumer_deployment_readback_locator",
    "consumer_feature_flag_contract_locator": "consumer_feature_flag_contract_locator",
    "ibvi_ads_delegation_contract_locator": "ibvi_ads_delegation_contract_locator",
    "consumer_repository": "consumer_repository",
    "consumer_commit_sha": "consumer_commit_sha",
    "routing_target": "routing_target",
})


def _require_member(value: object, allowed: frozenset[str], *, field_name: str) -> str:
    checked = _strict_str(value, field_name=field_name)
    if checked not in allowed:
        raise ClosedValidationError(f"{field_name}: expected one of {sorted(allowed)!r}, got {checked!r}")
    return checked


def _validate_consumer_identity(repository: object, commit_sha: object, routing_target: object, *, label: str) -> None:
    _require_exact_str(repository, expected=CONSUMER_REPOSITORY, field_name=f"{label}.consumer_repository")
    validate_hex40(
        _strict_str(commit_sha, field_name=f"{label}.consumer_commit_sha"), field_name=f"{label}.consumer_commit_sha"
    )
    _require_exact_str(routing_target, expected=SHADOW_ROUTING_TARGET, field_name=f"{label}.routing_target")


def _same_locator(left: ArtifactLocator, right: ArtifactLocator) -> bool:
    return canonicalize_jcs(left.to_dict()) == canonicalize_jcs(right.to_dict())


def _require_same_identity(mine: object, theirs: object, *, message: str) -> None:
    """Locators compare by canonical JCS bytes; every other identity member by exact equality."""
    if isinstance(mine, ArtifactLocator) and isinstance(theirs, ArtifactLocator):
        same = _same_locator(mine, theirs)
    else:
        same = type(mine) is type(theirs) and mine == theirs
    if not same:
        raise ClosedValidationError(message)


# --- closed nested query-log entry --------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RollbackQueryEntry(_SubjectBase):
    """Closed rollback query-log entry (8 keys; booleans are exact JSON bools)."""
    KEYS: ClassVar[frozenset[str]] = frozenset({
        "query_id", "dispatch_epoch_ms", "completion_epoch_ms", "route", "latency_ms", "status",
        "observed_flag_enabled", "boundary_member",
    })
    _LABEL: ClassVar[str] = "rollback_query_entry"
    query_id: str
    dispatch_epoch_ms: int
    completion_epoch_ms: int
    route: str
    latency_ms: int
    status: str
    observed_flag_enabled: bool
    boundary_member: bool

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> RollbackQueryEntry:
        return cls(**require_exact_keys(data, cls.KEYS, label=label or cls._LABEL))

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.query_id, field_name=f"{label}.query_id")
        dispatch = _safe_int(self.dispatch_epoch_ms, field_name=f"{label}.dispatch_epoch_ms", minimum=0)
        completion = _safe_int(self.completion_epoch_ms, field_name=f"{label}.completion_epoch_ms", minimum=0)
        if completion < dispatch:
            raise ClosedValidationError(f"{label}.completion_epoch_ms: must not precede dispatch_epoch_ms")
        _require_member(self.route, ROLLBACK_QUERY_ROUTES, field_name=f"{label}.route")
        latency = _safe_int(self.latency_ms, field_name=f"{label}.latency_ms", minimum=0)
        if latency != completion - dispatch:
            raise ClosedValidationError(
                f"{label}.latency_ms: must equal completion_epoch_ms - dispatch_epoch_ms ({completion - dispatch}),"
                f" got {latency}"
            )
        _require_member(self.status, ROLLBACK_QUERY_STATUSES, field_name=f"{label}.status")
        _require_strict_bool(self.observed_flag_enabled, field_name=f"{label}.observed_flag_enabled")
        _require_strict_bool(self.boundary_member, field_name=f"{label}.boundary_member")


def _entry_sort_key(entry: RollbackQueryEntry) -> tuple[bytes, int]:
    return (sort_key_utf8(entry.query_id), entry.dispatch_epoch_ms)


# --- P1 envelopes -------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class RollbackQueryLog(_RollbackEnvelopeBase):
    """Closed P1 `smart_ads/rollback_query_log/v1` envelope (8 core keys + `integrity`).

    Duplicate ``query_id`` values are admitted at parse time (Spec B5): the rollback verifier, not the
    parser, derives ``duplicate_count`` so that ``duplicate_count == 0`` is a non-vacuous check.
    """
    SCHEMA: ClassVar[str] = ROLLBACK_QUERY_LOG_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator rollback_mode toggle_event_locator entries"
        " log_captured_at_utc clock_attestation_locator log_entries_digest".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "rollback_query_log"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "toggle_event_locator": ROLLBACK_TOGGLE_EVENT_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _RECORD_LIST_FIELDS: ClassVar[Mapping[str, type[RollbackQueryEntry]]] = MappingProxyType(
        {"entries": RollbackQueryEntry}
    )
    migration_run_context_locator: ArtifactLocator
    rollback_mode: str
    toggle_event_locator: ArtifactLocator
    entries: tuple[RollbackQueryEntry, ...]
    log_captured_at_utc: str
    clock_attestation_locator: ArtifactLocator
    log_entries_digest: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        self._validate_locators()
        require_rollback_mode(self.rollback_mode, field_name=f"{label}.rollback_mode")
        entries = self._validate_entries(label)
        object.__setattr__(self, "entries", entries)
        utc_iso_to_epoch_ms(self.log_captured_at_utc, field_name=f"{label}.log_captured_at_utc")
        asserted = require_sha256(self.log_entries_digest, field_name=f"{label}.log_entries_digest")
        expected = jcs_sha256([entry.to_dict() for entry in entries])
        if asserted != expected:
            raise ClosedValidationError(f"{label}.log_entries_digest: recomputed {expected!r} != asserted {asserted!r}")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _validate_entries(self, label: str) -> tuple[RollbackQueryEntry, ...]:
        raw = self.entries
        if not isinstance(raw, (list, tuple)):
            raise ClosedValidationError(f"{label}.entries: expected list or tuple of RollbackQueryEntry")
        entries = tuple(
            _coerce_entry(item, field_name=f"{label}.entries[{idx}]") for idx, item in enumerate(raw)
        )
        if not 1 <= len(entries) <= MAX_LOG_ENTRIES:
            raise ClosedValidationError(f"{label}.entries: expected 1..{MAX_LOG_ENTRIES} entries, got {len(entries)}")
        for idx in range(1, len(entries)):
            if _entry_sort_key(entries[idx - 1]) > _entry_sort_key(entries[idx]):
                raise ClosedValidationError(
                    f"{label}.entries[{idx}]: entries must be non-decreasing by (query_id UTF-8 bytes, dispatch_epoch_ms)"
                )
        return entries


def _coerce_entry(item: object, *, field_name: str) -> RollbackQueryEntry:
    """Raw mappings (direct construction) are parsed; typed entries are re-validated from their `to_dict()`."""
    if isinstance(item, Mapping):
        return RollbackQueryEntry.from_dict(item, label=field_name)
    return _reparse_record(item, RollbackQueryEntry, field_name=field_name)


@dataclass(frozen=True, slots=True)
class RollbackToggleResult(_RollbackEnvelopeBase):
    """Closed P1 `smart_ads/rollback_toggle_result/v1` envelope (17 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = ROLLBACK_TOGGLE_RESULT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator rollback_protocol_locator toggle_event_locator"
        " feature_flag_ack_locator rollback_drain_locator feature_flag_readback_locator consumer_repository"
        " consumer_commit_sha consumer_deployment_readback_locator consumer_feature_flag_contract_locator"
        " ibvi_ads_delegation_contract_locator flag_key routing_target final_flag_enabled completed_at_utc"
        " clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "rollback_toggle_result"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "rollback_protocol_locator": ROLLBACK_TEST_PROTOCOL_SCHEMA,
        "toggle_event_locator": ROLLBACK_TOGGLE_EVENT_SCHEMA,
        "feature_flag_ack_locator": FEATURE_FLAG_ACK_RECORD_SCHEMA,
        "rollback_drain_locator": ROLLBACK_DRAIN_RECORD_SCHEMA,
        "feature_flag_readback_locator": FEATURE_FLAG_READBACK_RECORD_SCHEMA,
        "consumer_deployment_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
        "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
        "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    migration_run_context_locator: ArtifactLocator
    rollback_protocol_locator: ArtifactLocator
    toggle_event_locator: ArtifactLocator
    feature_flag_ack_locator: ArtifactLocator
    rollback_drain_locator: ArtifactLocator
    feature_flag_readback_locator: ArtifactLocator
    consumer_repository: str
    consumer_commit_sha: str
    consumer_deployment_readback_locator: ArtifactLocator
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    flag_key: str
    routing_target: str
    final_flag_enabled: bool
    completed_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        self._validate_locators()
        _validate_consumer_identity(self.consumer_repository, self.consumer_commit_sha, self.routing_target, label=label)
        _strict_id(self.flag_key, field_name=f"{label}.flag_key")
        require_literal_false(self.final_flag_enabled, field_name=f"{label}.final_flag_enabled")
        utc_iso_to_epoch_ms(self.completed_at_utc, field_name=f"{label}.completed_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


@dataclass(frozen=True, slots=True)
class RollbackTestReceipt(_RollbackEnvelopeBase):
    """Closed P1 `smart_ads/rollback_test_receipt/v1` envelope (30 core keys + `integrity`).

    ``dispatch_rate_per_second`` must be exactly `DISPATCH_RATE_RPS`; it defaults to that value only so
    direct constructors predating the field stay valid (the parser still requires the key).
    """
    SCHEMA: ClassVar[str] = ROLLBACK_TEST_RECEIPT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator shadow_acceptance_locator rollback_test_protocol_locator"
        " rollback_prestate_locator rollback_toggle_event_locator feature_flag_ack_locator rollback_drain_locator"
        " feature_flag_readback_locator rollback_query_log_locator rollback_toggle_result_locator"
        " rollback_test_effect_proof_locator gateway_id_set_digest transition_probe_id_set_digest"
        " legacy_id_set_digest injected_id_set_digest completed_id_set_digest gateway_success_count"
        " legacy_success_count transition_probe_count active_dispatch_duration_ms transition_duration_ms"
        " final_flag_enabled missing_count duplicate_count disallowed_route_count error_count completed_at_utc"
        " clock_attestation_locator dispatch_rate_per_second".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "rollback_test_receipt"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "shadow_acceptance_locator": SHADOW_ACCEPTANCE_RECORD_SCHEMA,
        "rollback_test_protocol_locator": ROLLBACK_TEST_PROTOCOL_SCHEMA,
        "rollback_prestate_locator": ROLLBACK_PRESTATE_RECORD_SCHEMA,
        "rollback_toggle_event_locator": ROLLBACK_TOGGLE_EVENT_SCHEMA,
        "feature_flag_ack_locator": FEATURE_FLAG_ACK_RECORD_SCHEMA,
        "rollback_drain_locator": ROLLBACK_DRAIN_RECORD_SCHEMA,
        "feature_flag_readback_locator": FEATURE_FLAG_READBACK_RECORD_SCHEMA,
        "rollback_query_log_locator": ROLLBACK_QUERY_LOG_SCHEMA,
        "rollback_toggle_result_locator": ROLLBACK_TOGGLE_RESULT_SCHEMA,
        "rollback_test_effect_proof_locator": EffectProof.SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _DIGEST_FIELDS: ClassVar[tuple[str, ...]] = (
        "gateway_id_set_digest", "transition_probe_id_set_digest", "legacy_id_set_digest",
        "injected_id_set_digest", "completed_id_set_digest",
    )
    _EXACT_INTS: ClassVar[Mapping[str, int]] = MappingProxyType({
        "gateway_success_count": GATEWAY_QUERY_COUNT,
        "legacy_success_count": LEGACY_QUERY_COUNT,
        "active_dispatch_duration_ms": ACTIVE_DISPATCH_MS,
        "dispatch_rate_per_second": DISPATCH_RATE_RPS,
        "missing_count": 0,
        "duplicate_count": 0,
        "disallowed_route_count": 0,
        "error_count": 0,
    })
    migration_run_context_locator: ArtifactLocator
    shadow_acceptance_locator: ArtifactLocator
    rollback_test_protocol_locator: ArtifactLocator
    rollback_prestate_locator: ArtifactLocator
    rollback_toggle_event_locator: ArtifactLocator
    feature_flag_ack_locator: ArtifactLocator
    rollback_drain_locator: ArtifactLocator
    feature_flag_readback_locator: ArtifactLocator
    rollback_query_log_locator: ArtifactLocator
    rollback_toggle_result_locator: ArtifactLocator
    rollback_test_effect_proof_locator: ArtifactLocator
    gateway_id_set_digest: str
    transition_probe_id_set_digest: str
    legacy_id_set_digest: str
    injected_id_set_digest: str
    completed_id_set_digest: str
    gateway_success_count: int
    legacy_success_count: int
    transition_probe_count: int
    active_dispatch_duration_ms: int
    transition_duration_ms: int
    final_flag_enabled: bool
    missing_count: int
    duplicate_count: int
    disallowed_route_count: int
    error_count: int
    completed_at_utc: str
    clock_attestation_locator: ArtifactLocator
    dispatch_rate_per_second: int = DISPATCH_RATE_RPS
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        self._validate_locators()
        for name in self._DIGEST_FIELDS:
            require_sha256(getattr(self, name), field_name=f"{label}.{name}")
        for name, expected in self._EXACT_INTS.items():
            _require_exact_int(getattr(self, name), expected=expected, field_name=f"{label}.{name}")
        _safe_int(self.transition_probe_count, field_name=f"{label}.transition_probe_count", minimum=1)
        transition = _safe_int(self.transition_duration_ms, field_name=f"{label}.transition_duration_ms", minimum=0)
        if transition > MAX_TRANSITION_DURATION_MS:
            raise ClosedValidationError(
                f"{label}.transition_duration_ms: expected <= {MAX_TRANSITION_DURATION_MS}, got {transition}"
            )
        require_literal_false(self.final_flag_enabled, field_name=f"{label}.final_flag_enabled")
        utc_iso_to_epoch_ms(self.completed_at_utc, field_name=f"{label}.completed_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


# --- `rollback_target` effect subject -----------------------------------------------------
def _subject_locator(raw: object, *, field_name: str, expected_type: str) -> ArtifactLocator:
    if type(raw) is ArtifactLocator:
        return _typed_locator(raw, field_name=field_name, expected_type=expected_type)
    return _parse_locator(raw, field_name=field_name, expected_type=expected_type)


def _parse_rollback_target_subject(subject: object, label: str) -> dict[str, Any]:
    mapping = require_exact_keys(require_mapping(subject, label=label), ROLLBACK_TARGET_SUBJECT_KEYS, label=label)
    _require_exact_str(mapping["subject_kind"], expected=ROLLBACK_TARGET_SUBJECT_KIND, field_name=f"{label}.subject_kind")
    parsed: dict[str, Any] = dict(mapping)
    for name, expected_type in _SUBJECT_LOCATOR_TYPES.items():
        parsed[name] = _subject_locator(mapping[name], field_name=f"{label}.{name}", expected_type=expected_type)
    _require_locator_digest_pair(
        parsed["consumer_deployment_readback_locator"], mapping["consumer_deployment_readback_digest"],
        expected_type=CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
        loc_field=f"{label}.consumer_deployment_readback_locator",
        digest_field=f"{label}.consumer_deployment_readback_digest",
    )
    _validate_consumer_identity(
        mapping["consumer_repository"], mapping["consumer_commit_sha"], mapping["routing_target"], label=label
    )
    return parsed


def validate_rollback_target_subject(
    subject: Mapping[str, Any],
    toggle_result: RollbackToggleResult | None = None,
    *,
    expected_run_loc: ArtifactLocator | None = None,
) -> None:
    """Enforce the closed ADR §12.3 `rollback_target` subject (exactly 12 keys) and optional identity parity.

    Locator members may be JSON mappings or `ArtifactLocator` instances. When ``toggle_result`` is given every
    shared identity member must equal the corresponding `RollbackToggleResult` field; when ``expected_run_loc``
    is given the subject's ``migration_run_context_locator`` must equal it.
    """
    label = "rollback_target_subject"
    parsed = _parse_rollback_target_subject(subject, label)
    if expected_run_loc is not None:
        run_loc = _typed_locator(expected_run_loc, field_name=f"{label}.expected_run_loc", expected_type=RUN_CONTEXT_SCHEMA)
        _require_same_identity(
            parsed["migration_run_context_locator"], run_loc,
            message=f"{label}.migration_run_context_locator: does not match expected_run_loc",
        )
    if toggle_result is None:
        return
    checked = _reparse_p1(toggle_result, RollbackToggleResult, label=f"{label}.toggle_result")
    for name, toggle_field in _SUBJECT_TOGGLE_PARITY.items():
        _require_same_identity(
            parsed[name], getattr(checked, toggle_field),
            message=f"{label}.{name}: does not match rollback_toggle_result.{toggle_field}",
        )


__all__ = [
    "ROLLBACK_QUERY_ROUTES", "ROLLBACK_QUERY_STATUSES", "ROLLBACK_TARGET_SUBJECT_KEYS",
    "ROLLBACK_TARGET_SUBJECT_KIND", "RollbackQueryEntry", "RollbackQueryLog", "RollbackTestReceipt",
    "RollbackToggleResult", "validate_rollback_target_subject",
]
