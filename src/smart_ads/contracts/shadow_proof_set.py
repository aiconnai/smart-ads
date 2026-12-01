"""Closed P1 shadow-mode activation result, operational-read proof set, and shadow acceptance record contracts."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final, TypeVar

from smart_ads.contracts.activation_reconciliation import (
    CONSUMER_REPOSITORY,
    RUN_CONTEXT_SCHEMA,
    require_literal_true,
    require_prefixed_ref,
    require_sha256,
    require_utc_micros,
)
from smart_ads.contracts.effects import (
    EffectProof,
    _P1EnvelopeBase,
    _reparse_p1,
    _require_json_list,
    _require_locator_digest_pair,
    _safe_int,
    _sorted_locator_tuple,
    _split_p1_envelope,
    _strict_id,
    _strict_str,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.operational_evidence import OperationalReadEvidence
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, require_mapping, validate_hex40

_E = TypeVar("_E", bound="_ShadowEnvelopeBase")

CONSUMER_DEPLOYMENT_READBACK_SCHEMA: Final[str] = "smart_ads/consumer_deployment_readback/v1"
CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA: Final[str] = "smart_ads/consumer_feature_flag_contract/v1"
IBVI_ADS_DELEGATION_CONTEXT_SCHEMA: Final[str] = "smart_ads/ibvi_ads_delegation_context/v1"
LIVE_CERTIFICATION_CERTIFICATE_SCHEMA: Final[str] = "smart_ads/live_certification_certificate/v1"
LIVE_CERTIFICATION_HEAD_SCHEMA: Final[str] = "smart_ads/live_certification_head/v1"
LEGACY_SEAM_RELEASE_SCHEMA: Final[str] = "smart_ads/legacy_seam_release/v1"
SEAM_PARITY_RECORD_SCHEMA: Final[str] = "smart_ads/seam_parity_record/v1"
ACCEPTANCE_PROFILE_SCHEMA: Final[str] = "smart_ads/acceptance_profile/v1"
BUSINESS_CALENDAR_SCHEMA: Final[str] = "smart_ads/business_calendar/v1"
DAILY_ACCEPTANCE_TOKEN_SCHEMA: Final[str] = "smart_ads/daily_acceptance_token/v1"
WEEKLY_ACCEPTANCE_TOKEN_SCHEMA: Final[str] = "smart_ads/weekly_acceptance_token/v1"
SHADOW_ROUTING_TARGET: Final[str] = "/ibvi-ads"
DAILY_TOKEN_COUNT: Final[int] = 5
WEEKLY_TOKEN_COUNT: Final[int] = 4
SHADOW_TARGET_SUBJECT_KIND: Final[str] = "shadow_target"
SHADOW_TARGET_SUBJECT_KEYS: Final[frozenset[str]] = frozenset({
    "subject_kind", "migration_run_context_locator", "seam_parity_record_locator",
    "live_certification_certificate_locator", "legacy_seam_release_locator", "consumer_repository",
    "consumer_commit_sha", "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_context_locator",
    "tenant_ref", "binding_ref",
})
_SUBJECT_STRING_FIELDS: Final[tuple[str, ...]] = ("consumer_repository", "consumer_commit_sha", "tenant_ref", "binding_ref")
_SUBJECT_LOCATOR_FIELDS: Final[tuple[str, ...]] = tuple(
    sorted(SHADOW_TARGET_SUBJECT_KEYS - {"subject_kind", *_SUBJECT_STRING_FIELDS})
)


def _require_literal_false(value: object, *, field_name: str) -> bool:
    if type(value) is not bool or value is not False:
        raise ClosedValidationError(f"{field_name}: expected JSON literal false, got {value!r}")
    return value


def _ordered_distinct_locators(values: object, *, field_name: str, expected_type: str, length: int) -> tuple[ArtifactLocator, ...]:
    """Validate an ordered (not re-sorted) tuple of exactly ``length`` distinct typed locators."""
    if not isinstance(values, (list, tuple)):
        raise ClosedValidationError(f"{field_name}: expected list or tuple of ArtifactLocator")
    items = tuple(
        _typed_locator(item, field_name=f"{field_name}[{idx}]", expected_type=expected_type) for idx, item in enumerate(values)
    )
    if len(items) != length:
        raise ClosedValidationError(f"{field_name}: expected exactly {length} locators, got {len(items)}")
    if len({canonicalize_jcs(loc.to_dict()) for loc in items}) != length:
        raise ClosedValidationError(f"{field_name}: duplicate locator")
    return items


def _parse_locator(raw: object, *, field_name: str, expected_type: str | None) -> ArtifactLocator:
    """Parse a JSON locator mapping, prefixing any validation failure with ``field_name``."""
    try:
        return ArtifactLocator.from_dict(require_mapping(raw, label=field_name), expected_type=expected_type)
    except ClosedValidationError as exc:
        raise ClosedValidationError(f"{field_name}: {exc}") from None


def _require_locator_set_digest(value: object, locators: tuple[ArtifactLocator, ...], *, field_name: str) -> str:
    checked = require_sha256(value, field_name=field_name)
    expected = jcs_sha256([loc.to_dict() for loc in locators])
    if checked != expected:
        raise ClosedValidationError(f"{field_name}: recomputed {expected!r} != asserted {checked!r}")
    return checked


class _ShadowEnvelopeBase(_P1EnvelopeBase):
    """Adds locator-tuple parsing and declarative single-locator validation to `_P1EnvelopeBase`."""
    __slots__ = ()
    _LOCATOR_TUPLE_FIELDS: ClassVar[Mapping[str, str]] = MappingProxyType({})

    @classmethod
    def from_dict(cls: type[_E], data: object, *, require_signed: bool = False) -> _E:
        label = cls._LABEL
        m, integrity = _split_p1_envelope(data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=label, require_signed=require_signed)
        kwargs: dict[str, Any] = {}
        for key in cls.CORE_KEYS - {"$schema"}:
            if key in cls._LOCATOR_FIELDS:
                kwargs[key] = _parse_locator(m[key], field_name=f"{label}.{key}", expected_type=cls._LOCATOR_FIELDS[key])
            elif key in cls._LOCATOR_TUPLE_FIELDS:
                expected = cls._LOCATOR_TUPLE_FIELDS[key]
                raw = _require_json_list(m, key, label=label)
                kwargs[key] = tuple(
                    _parse_locator(item, field_name=f"{label}.{key}[{idx}]", expected_type=expected) for idx, item in enumerate(raw)
                )
            else:
                kwargs[key] = m[key]
        return cls(**kwargs, integrity=integrity)

    def _validate_locators(self) -> None:
        for name, expected in self._LOCATOR_FIELDS.items():
            _typed_locator(getattr(self, name), field_name=f"{self._LABEL}.{name}", expected_type=expected)

    def _validate_live_certification(self) -> None:
        label = self._LABEL
        _safe_int(getattr(self, "live_certification_head_epoch"), field_name=f"{label}.live_certification_head_epoch", minimum=1)
        require_sha256(getattr(self, "certified_fingerprint_digest"), field_name=f"{label}.certified_fingerprint_digest")


@dataclass(frozen=True, slots=True)
class ShadowModeActivationResult(_ShadowEnvelopeBase):
    """Closed P1 `smart_ads/shadow_mode_activation_result/v1` envelope."""
    SCHEMA: ClassVar[str] = "smart_ads/shadow_mode_activation_result/v1"
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema activation_result_id migration_run_context_locator tenant_ref binding_ref"
        " consumer_deployment_readback_locator consumer_feature_flag_contract_locator"
        " consumer_feature_flag_contract_digest ibvi_ads_delegation_context_locator ibvi_ads_delegation_context_digest"
        " live_certification_certificate_locator live_certification_head_locator live_certification_head_epoch"
        " certified_fingerprint_digest legacy_seam_release_locator seam_parity_record_locator consumer_repository"
        " consumer_commit_sha routing_target flag_key default_enabled shadow_mode_enabled activated_at_utc"
        " shadow_authorization_expires_at_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "shadow_mode_activation_result"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "consumer_deployment_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
        "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
        "ibvi_ads_delegation_context_locator": IBVI_ADS_DELEGATION_CONTEXT_SCHEMA,
        "live_certification_certificate_locator": LIVE_CERTIFICATION_CERTIFICATE_SCHEMA,
        "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
        "legacy_seam_release_locator": LEGACY_SEAM_RELEASE_SCHEMA,
        "seam_parity_record_locator": SEAM_PARITY_RECORD_SCHEMA,
    })
    activation_result_id: str
    migration_run_context_locator: ArtifactLocator
    tenant_ref: str
    binding_ref: str
    consumer_deployment_readback_locator: ArtifactLocator
    consumer_feature_flag_contract_locator: ArtifactLocator
    consumer_feature_flag_contract_digest: str
    ibvi_ads_delegation_context_locator: ArtifactLocator
    ibvi_ads_delegation_context_digest: str
    live_certification_certificate_locator: ArtifactLocator
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    certified_fingerprint_digest: str
    legacy_seam_release_locator: ArtifactLocator
    seam_parity_record_locator: ArtifactLocator
    consumer_repository: str
    consumer_commit_sha: str
    routing_target: str
    flag_key: str
    default_enabled: bool
    shadow_mode_enabled: bool
    activated_at_utc: str
    shadow_authorization_expires_at_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.activation_result_id, field_name=f"{label}.activation_result_id")
        self._validate_locators()
        require_prefixed_ref(self.tenant_ref, field_name=f"{label}.tenant_ref", prefix="tenant")
        require_prefixed_ref(self.binding_ref, field_name=f"{label}.binding_ref", prefix="binding")
        self._validate_locator_digest_pairs(label)
        self._validate_live_certification()
        self._validate_consumer(label)
        _strict_id(self.flag_key, field_name=f"{label}.flag_key")
        _require_literal_false(self.default_enabled, field_name=f"{label}.default_enabled")
        require_literal_true(self.shadow_mode_enabled, field_name=f"{label}.shadow_mode_enabled")
        activated = require_utc_micros(self.activated_at_utc, field_name=f"{label}.activated_at_utc")
        expires = require_utc_micros(
            self.shadow_authorization_expires_at_utc, field_name=f"{label}.shadow_authorization_expires_at_utc"
        )
        if activated >= expires:
            raise ClosedValidationError(f"{label}: activated_at_utc must precede shadow_authorization_expires_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _validate_locator_digest_pairs(self, label: str) -> None:
        pairs = (
            ("consumer_feature_flag_contract_locator", "consumer_feature_flag_contract_digest", CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA),
            ("ibvi_ads_delegation_context_locator", "ibvi_ads_delegation_context_digest", IBVI_ADS_DELEGATION_CONTEXT_SCHEMA),
        )
        for loc_field, digest_field, expected_type in pairs:
            _require_locator_digest_pair(
                getattr(self, loc_field), getattr(self, digest_field), expected_type=expected_type,
                loc_field=f"{label}.{loc_field}", digest_field=f"{label}.{digest_field}",
            )

    def _validate_consumer(self, label: str) -> None:
        if _strict_str(self.consumer_repository, field_name=f"{label}.consumer_repository") != CONSUMER_REPOSITORY:
            raise ClosedValidationError(f"{label}.consumer_repository: expected {CONSUMER_REPOSITORY!r}")
        validate_hex40(
            _strict_str(self.consumer_commit_sha, field_name=f"{label}.consumer_commit_sha"),
            field_name=f"{label}.consumer_commit_sha",
        )
        if _strict_str(self.routing_target, field_name=f"{label}.routing_target") != SHADOW_ROUTING_TARGET:
            raise ClosedValidationError(f"{label}.routing_target: expected {SHADOW_ROUTING_TARGET!r}")


@dataclass(frozen=True, slots=True)
class OperationalReadProofSet(_ShadowEnvelopeBase):
    """Closed P1 `smart_ads/operational_read_proof_set/v1` envelope (canonical union over the 9 acceptance tokens)."""
    SCHEMA: ClassVar[str] = "smart_ads/operational_read_proof_set/v1"
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema proof_set_id migration_run_context_locator acceptance_profile_locator"
        " live_certification_head_locator live_certification_head_epoch certified_fingerprint_digest"
        " operational_read_evidence_locators operational_read_evidence_set_digest"
        " operational_read_effect_proof_locators operational_read_effect_proof_set_digest assembled_at_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "operational_read_proof_set"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "acceptance_profile_locator": ACCEPTANCE_PROFILE_SCHEMA,
        "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
    })
    _LOCATOR_TUPLE_FIELDS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "operational_read_evidence_locators": OperationalReadEvidence.SCHEMA,
        "operational_read_effect_proof_locators": EffectProof.SCHEMA,
    })
    proof_set_id: str
    migration_run_context_locator: ArtifactLocator
    acceptance_profile_locator: ArtifactLocator
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    certified_fingerprint_digest: str
    operational_read_evidence_locators: tuple[ArtifactLocator, ...]
    operational_read_evidence_set_digest: str
    operational_read_effect_proof_locators: tuple[ArtifactLocator, ...]
    operational_read_effect_proof_set_digest: str
    assembled_at_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.proof_set_id, field_name=f"{label}.proof_set_id")
        self._validate_locators()
        self._validate_live_certification()
        for loc_field, digest_field in (
            ("operational_read_evidence_locators", "operational_read_evidence_set_digest"),
            ("operational_read_effect_proof_locators", "operational_read_effect_proof_set_digest"),
        ):
            locs = _sorted_locator_tuple(
                getattr(self, loc_field), field_name=f"{label}.{loc_field}", expected_type=self._LOCATOR_TUPLE_FIELDS[loc_field]
            )
            object.__setattr__(self, loc_field, locs)
            _require_locator_set_digest(getattr(self, digest_field), locs, field_name=f"{label}.{digest_field}")
        require_utc_micros(self.assembled_at_utc, field_name=f"{label}.assembled_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


@dataclass(frozen=True, slots=True)
class ShadowAcceptanceRecord(_ShadowEnvelopeBase):
    """Closed P1 `smart_ads/shadow_acceptance_record/v1` envelope (5 daily + 4 weekly acceptance tokens)."""
    SCHEMA: ClassVar[str] = "smart_ads/shadow_acceptance_record/v1"
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema shadow_acceptance_id migration_run_context_locator acceptance_profile_locator business_calendar_locator"
        " shadow_mode_effect_proof_locator shadow_mode_activation_result_locator live_certification_head_locator"
        " live_certification_head_epoch certified_fingerprint_digest daily_token_locators weekly_token_locators"
        " operational_read_proof_set_locator operational_read_evidence_set_digest"
        " operational_read_effect_proof_set_digest accepted_at_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "shadow_acceptance_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "acceptance_profile_locator": ACCEPTANCE_PROFILE_SCHEMA,
        "business_calendar_locator": BUSINESS_CALENDAR_SCHEMA,
        "shadow_mode_effect_proof_locator": EffectProof.SCHEMA,
        "shadow_mode_activation_result_locator": ShadowModeActivationResult.SCHEMA,
        "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
        "operational_read_proof_set_locator": OperationalReadProofSet.SCHEMA,
    })
    _LOCATOR_TUPLE_FIELDS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "daily_token_locators": DAILY_ACCEPTANCE_TOKEN_SCHEMA,
        "weekly_token_locators": WEEKLY_ACCEPTANCE_TOKEN_SCHEMA,
    })
    _TOKEN_COUNTS: ClassVar[Mapping[str, int]] = MappingProxyType({
        "daily_token_locators": DAILY_TOKEN_COUNT,
        "weekly_token_locators": WEEKLY_TOKEN_COUNT,
    })
    shadow_acceptance_id: str
    migration_run_context_locator: ArtifactLocator
    acceptance_profile_locator: ArtifactLocator
    business_calendar_locator: ArtifactLocator
    shadow_mode_effect_proof_locator: ArtifactLocator
    shadow_mode_activation_result_locator: ArtifactLocator
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    certified_fingerprint_digest: str
    daily_token_locators: tuple[ArtifactLocator, ...]
    weekly_token_locators: tuple[ArtifactLocator, ...]
    operational_read_proof_set_locator: ArtifactLocator
    operational_read_evidence_set_digest: str
    operational_read_effect_proof_set_digest: str
    accepted_at_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.shadow_acceptance_id, field_name=f"{label}.shadow_acceptance_id")
        self._validate_locators()
        self._validate_live_certification()
        for name, expected_type in self._LOCATOR_TUPLE_FIELDS.items():
            locs = _ordered_distinct_locators(
                getattr(self, name), field_name=f"{label}.{name}", expected_type=expected_type, length=self._TOKEN_COUNTS[name]
            )
            object.__setattr__(self, name, locs)
        for name in ("operational_read_evidence_set_digest", "operational_read_effect_proof_set_digest"):
            require_sha256(getattr(self, name), field_name=f"{label}.{name}")
        require_utc_micros(self.accepted_at_utc, field_name=f"{label}.accepted_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


def validate_shadow_target_subject(subject: Mapping[str, Any], activation: ShadowModeActivationResult) -> None:
    """Enforce the closed ADR §12.3 `shadow_target` subject key set and exact field parity with ``activation``.

    Locator members may be JSON mappings or `ArtifactLocator` instances; every member must equal the
    corresponding `ShadowModeActivationResult` field (zero extra or missing keys).
    """
    label = "shadow_target_subject"
    checked_activation = _reparse_p1(activation, ShadowModeActivationResult, label="shadow_target_subject.activation")
    mapping = require_mapping(subject, label=label)
    require_exact_keys(mapping, SHADOW_TARGET_SUBJECT_KEYS, label=label)
    if _strict_str(mapping["subject_kind"], field_name=f"{label}.subject_kind") != SHADOW_TARGET_SUBJECT_KIND:
        raise ClosedValidationError(f"{label}.subject_kind: expected {SHADOW_TARGET_SUBJECT_KIND!r}")
    for name in _SUBJECT_STRING_FIELDS:
        if _strict_str(mapping[name], field_name=f"{label}.{name}") != getattr(checked_activation, name):
            raise ClosedValidationError(f"{label}.{name}: does not match shadow_mode_activation_result.{name}")
    for name in _SUBJECT_LOCATOR_FIELDS:
        expected: ArtifactLocator = getattr(checked_activation, name)
        raw = mapping[name]
        field_name = f"{label}.{name}"
        loc = (
            _typed_locator(raw, field_name=field_name, expected_type=expected.artifact_type)
            if type(raw) is ArtifactLocator
            else _parse_locator(raw, field_name=field_name, expected_type=expected.artifact_type)
        )
        if canonicalize_jcs(loc.to_dict()) != canonicalize_jcs(expected.to_dict()):
            raise ClosedValidationError(f"{field_name}: does not match shadow_mode_activation_result.{name}")


__all__ = [
    "ACCEPTANCE_PROFILE_SCHEMA", "BUSINESS_CALENDAR_SCHEMA", "CONSUMER_DEPLOYMENT_READBACK_SCHEMA",
    "CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA", "DAILY_ACCEPTANCE_TOKEN_SCHEMA", "DAILY_TOKEN_COUNT",
    "IBVI_ADS_DELEGATION_CONTEXT_SCHEMA", "LEGACY_SEAM_RELEASE_SCHEMA", "LIVE_CERTIFICATION_CERTIFICATE_SCHEMA",
    "LIVE_CERTIFICATION_HEAD_SCHEMA", "OperationalReadProofSet", "SEAM_PARITY_RECORD_SCHEMA",
    "SHADOW_ROUTING_TARGET", "SHADOW_TARGET_SUBJECT_KEYS", "SHADOW_TARGET_SUBJECT_KIND",
    "ShadowAcceptanceRecord", "ShadowModeActivationResult", "WEEKLY_ACCEPTANCE_TOKEN_SCHEMA",
    "WEEKLY_TOKEN_COUNT", "validate_shadow_target_subject",
]
