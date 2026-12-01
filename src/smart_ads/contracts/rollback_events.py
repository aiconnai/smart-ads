"""Closed P1 rollback toggle / flag-ack / drain / flag-readback event contracts (Subprojeto 14, Wave 1B).

Pure contract layer: imports only stdlib ``collections.abc``, ``dataclasses``, ``types``, ``typing`` and
``smart_ads.contracts.*``. Every schema constant, protocol constant and shared helper is reused from
`smart_ads.contracts.rollback_protocol` (single source); this module adds no literals of its own beyond
field names.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import ClassVar

from smart_ads.contracts.effects import AuthorizationReceipt, _strict_id, _verify_p1_integrity
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity
from smart_ads.contracts.rollback_protocol import (
    CLOCK_ATTESTATION_SCHEMA,
    FEATURE_FLAG_ACK_RECORD_SCHEMA,
    FEATURE_FLAG_READBACK_RECORD_SCHEMA,
    ROLLBACK_DRAIN_RECORD_SCHEMA,
    ROLLBACK_TOGGLE_EVENT_SCHEMA,
    RUN_CONTEXT_SCHEMA,
    SHADOW_ROUTING_TARGET,
    _require_exact_int,
    _require_exact_str,
    _RollbackEnvelopeBase,
    require_literal_false,
    require_literal_true,
    require_rollback_mode,
    sorted_unique_ids,
    utc_iso_to_epoch_ms,
)


def _locators(**extra: str) -> Mapping[str, str | None]:
    """Typed-locator map shared by every rollback event: run context + clock attestation + ``extra``."""
    return MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
        **extra,
    })


class _RollbackEventBase(_RollbackEnvelopeBase):
    """Declarative validation shared by the four rollback event envelopes.

    Subclasses declare which fields are strict ids, literal ``false``/``true`` booleans, the routing
    target, sorted id lists, and the ``(utc_field, epoch_ms_field)`` pair whose epoch must equal the
    exact millisecond conversion of the UTC timestamp.
    """
    __slots__ = ()
    _TIME_PAIR: ClassVar[tuple[str, str]]
    _STRICT_ID_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _FALSE_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _TRUE_FIELDS: ClassVar[frozenset[str]] = frozenset()
    _ROUTING_FIELDS: ClassVar[frozenset[str]] = frozenset()

    def __post_init__(self) -> None:
        label = self._LABEL
        self._validate_locators()
        require_rollback_mode(getattr(self, "rollback_mode"), field_name=f"{label}.rollback_mode")
        for name in sorted(self._STRICT_ID_FIELDS):
            _strict_id(getattr(self, name), field_name=f"{label}.{name}")
        for name in sorted(self._FALSE_FIELDS):
            require_literal_false(getattr(self, name), field_name=f"{label}.{name}")
        for name in sorted(self._TRUE_FIELDS):
            require_literal_true(getattr(self, name), field_name=f"{label}.{name}")
        for name in sorted(self._ROUTING_FIELDS):
            _require_exact_str(getattr(self, name), expected=SHADOW_ROUTING_TARGET, field_name=f"{label}.{name}")
        self._validate_id_lists(label)
        self._validate_time_pair(label)
        _verify_p1_integrity(getattr(self, "integrity"), self.to_dict, label=label)

    def _validate_id_lists(self, label: str) -> None:
        for name in sorted(self._ID_LIST_FIELDS):
            ids = sorted_unique_ids(getattr(self, name), field_name=f"{label}.{name}", min_len=1)
            object.__setattr__(self, name, ids)

    def _validate_time_pair(self, label: str) -> None:
        utc_field, epoch_field = self._TIME_PAIR
        expected = utc_iso_to_epoch_ms(getattr(self, utc_field), field_name=f"{label}.{utc_field}")
        _require_exact_int(getattr(self, epoch_field), expected=expected, field_name=f"{label}.{epoch_field}")


@dataclass(frozen=True, slots=True)
class RollbackToggleEvent(_RollbackEventBase):
    """Closed P1 `smart_ads/rollback_toggle_event/v1` envelope (11 core keys + `integrity`).

    Records the authorized flip of the gateway feature flag to ``false`` (routing falls back to the
    shadow routing target) together with the boundary queries in flight at the toggle instant.
    """
    SCHEMA: ClassVar[str] = ROLLBACK_TOGGLE_EVENT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator rollback_mode authorization_locator flag_key target_flag_enabled"
        " routing_target boundary_query_ids toggled_at_utc toggle_epoch_ms clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "rollback_toggle_event"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = _locators(authorization_locator=AuthorizationReceipt.SCHEMA)
    _ID_LIST_FIELDS: ClassVar[frozenset[str]] = frozenset({"boundary_query_ids"})
    _STRICT_ID_FIELDS: ClassVar[frozenset[str]] = frozenset({"flag_key"})
    _FALSE_FIELDS: ClassVar[frozenset[str]] = frozenset({"target_flag_enabled"})
    _ROUTING_FIELDS: ClassVar[frozenset[str]] = frozenset({"routing_target"})
    _TIME_PAIR: ClassVar[tuple[str, str]] = ("toggled_at_utc", "toggle_epoch_ms")
    migration_run_context_locator: ArtifactLocator
    rollback_mode: str
    authorization_locator: ArtifactLocator
    flag_key: str
    target_flag_enabled: bool
    routing_target: str
    boundary_query_ids: tuple[str, ...]
    toggled_at_utc: str
    toggle_epoch_ms: int
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None


@dataclass(frozen=True, slots=True)
class FeatureFlagAckRecord(_RollbackEventBase):
    """Closed P1 `smart_ads/feature_flag_ack_record/v1` envelope (11 core keys + `integrity`).

    The consumer's acknowledgement that it observed the toggled flag as ``false`` and the boundary
    query ids it saw in flight.
    """
    SCHEMA: ClassVar[str] = FEATURE_FLAG_ACK_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator rollback_mode toggle_event_locator flag_key observed_flag_enabled"
        " routing_target observed_boundary_query_ids acked_at_utc ack_epoch_ms clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "feature_flag_ack_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = _locators(toggle_event_locator=ROLLBACK_TOGGLE_EVENT_SCHEMA)
    _ID_LIST_FIELDS: ClassVar[frozenset[str]] = frozenset({"observed_boundary_query_ids"})
    _STRICT_ID_FIELDS: ClassVar[frozenset[str]] = frozenset({"flag_key"})
    _FALSE_FIELDS: ClassVar[frozenset[str]] = frozenset({"observed_flag_enabled"})
    _ROUTING_FIELDS: ClassVar[frozenset[str]] = frozenset({"routing_target"})
    _TIME_PAIR: ClassVar[tuple[str, str]] = ("acked_at_utc", "ack_epoch_ms")
    migration_run_context_locator: ArtifactLocator
    rollback_mode: str
    toggle_event_locator: ArtifactLocator
    flag_key: str
    observed_flag_enabled: bool
    routing_target: str
    observed_boundary_query_ids: tuple[str, ...]
    acked_at_utc: str
    ack_epoch_ms: int
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None


@dataclass(frozen=True, slots=True)
class RollbackDrainRecord(_RollbackEventBase):
    """Closed P1 `smart_ads/rollback_drain_record/v1` envelope (9 core keys + `integrity`).

    Asserts that every in-flight query admitted before the toggle has drained.
    """
    SCHEMA: ClassVar[str] = ROLLBACK_DRAIN_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator rollback_mode toggle_event_locator drained_query_ids"
        " all_inflight_drained drained_at_utc drain_epoch_ms clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "rollback_drain_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = _locators(toggle_event_locator=ROLLBACK_TOGGLE_EVENT_SCHEMA)
    _ID_LIST_FIELDS: ClassVar[frozenset[str]] = frozenset({"drained_query_ids"})
    _TRUE_FIELDS: ClassVar[frozenset[str]] = frozenset({"all_inflight_drained"})
    _TIME_PAIR: ClassVar[tuple[str, str]] = ("drained_at_utc", "drain_epoch_ms")
    migration_run_context_locator: ArtifactLocator
    rollback_mode: str
    toggle_event_locator: ArtifactLocator
    drained_query_ids: tuple[str, ...]
    all_inflight_drained: bool
    drained_at_utc: str
    drain_epoch_ms: int
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None


@dataclass(frozen=True, slots=True)
class FeatureFlagReadbackRecord(_RollbackEventBase):
    """Closed P1 `smart_ads/feature_flag_readback_record/v1` envelope (11 core keys + `integrity`).

    Post-drain readback confirming the flag still reads ``false`` on the shadow routing target.
    """
    SCHEMA: ClassVar[str] = FEATURE_FLAG_READBACK_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator rollback_mode drain_record_locator flag_key observed_flag_enabled"
        " routing_target post_drain_confirmed readback_at_utc readback_epoch_ms clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "feature_flag_readback_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = _locators(drain_record_locator=ROLLBACK_DRAIN_RECORD_SCHEMA)
    _STRICT_ID_FIELDS: ClassVar[frozenset[str]] = frozenset({"flag_key"})
    _FALSE_FIELDS: ClassVar[frozenset[str]] = frozenset({"observed_flag_enabled"})
    _TRUE_FIELDS: ClassVar[frozenset[str]] = frozenset({"post_drain_confirmed"})
    _ROUTING_FIELDS: ClassVar[frozenset[str]] = frozenset({"routing_target"})
    _TIME_PAIR: ClassVar[tuple[str, str]] = ("readback_at_utc", "readback_epoch_ms")
    migration_run_context_locator: ArtifactLocator
    rollback_mode: str
    drain_record_locator: ArtifactLocator
    flag_key: str
    observed_flag_enabled: bool
    routing_target: str
    post_drain_confirmed: bool
    readback_at_utc: str
    readback_epoch_ms: int
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None


ROLLBACK_EVENT_CLASSES: tuple[type[_RollbackEventBase], ...] = (
    RollbackToggleEvent, FeatureFlagAckRecord, RollbackDrainRecord, FeatureFlagReadbackRecord,
)

__all__ = [
    "ROLLBACK_EVENT_CLASSES", "FeatureFlagAckRecord", "FeatureFlagReadbackRecord",
    "RollbackDrainRecord", "RollbackToggleEvent",
]
