"""Closed P1 live-read activation receipt and reservation reconciliation record contracts (ADR-0001 §12.4)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import ClassVar, Final

from smart_ads.contracts.effects import (
    AuthorizationReservationRecord,
    _P1EnvelopeBase,
    _require_locator_digest_pair,
    _strict_id,
    _strict_str,
    _typed_locator,
    _validate_nonce,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    parse_timestamp_utc_micros,
    validate_hex40,
    validate_opaque_ref,
    validate_sha256_prefixed,
    validate_timestamp_utc_seconds,
)

RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_WHEEL_PROVENANCE_SCHEMA: Final[str] = "smart_ads/wheel_build_provenance/v1"
_LEGACY_SEAM_RELEASE_SCHEMA: Final[str] = "smart_ads/legacy_seam_release/v1"
_DELEGATION_CONTRACT_SCHEMA: Final[str] = "smart_ads/ibvi_ads_delegation_contract/v1"
_FEATURE_FLAG_CONTRACT_SCHEMA: Final[str] = "smart_ads/consumer_feature_flag_contract/v1"
_LEGACY_STEP2_SCHEMA: Final[str] = "smart_ads/legacy_step2_implementation_evidence/v1"
_RESERVATION_SCHEMA: Final[str] = AuthorizationReservationRecord.SCHEMA
CONSUMER_REPOSITORY: Final[str] = "limaronaldo/hermes-ronaldo"
QUARANTINED_STATUS: Final[str] = "in_doubt"
AMBIGUOUS_EXTERNAL_EFFECT: Final[str] = "ambiguous_external_effect"
RECONCILABLE_IN_DOUBT_REASONS: Final[frozenset[str]] = frozenset(
    {"pre_dispatch_freshness_failure", "pre_mutation_conflict_or_drift", AMBIGUOUS_EXTERNAL_EFFECT}
)


def require_literal_true(value: object, *, field_name: str) -> bool:
    """Accept only the JSON literal ``true`` (exact ``bool``, not ``1``/``"true"``)."""
    if type(value) is not bool or value is not True:
        raise ClosedValidationError(f"{field_name}: expected JSON literal true, got {value!r}")
    return value


def _require_strict_bool(value: object, *, field_name: str) -> bool:
    if type(value) is not bool:
        raise ClosedValidationError(f"{field_name}: expected JSON bool, got {type(value).__name__}")
    return value


def require_sha256(value: object, *, field_name: str) -> str:
    """Exact ``str`` holding a lowercase ``sha256:<64 hex>`` digest."""
    return validate_sha256_prefixed(_strict_str(value, field_name=field_name), field_name=field_name)


def require_prefixed_ref(value: object, *, field_name: str, prefix: str) -> str:
    """Exact ``str`` opaque reference of the form ``<prefix>:<id>``."""
    checked = _strict_str(value, field_name=field_name)
    return validate_opaque_ref(checked, field_name=field_name, expected_prefix=prefix)


def require_utc_micros(value: object, *, field_name: str, whole_seconds_only: bool = False) -> int:
    """Exact ``str`` canonical UTC timestamp converted to epoch microseconds.

    Accepts ``YYYY-MM-DDTHH:MM:SSZ`` and ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` by default; with
    ``whole_seconds_only=True`` only the whole-second form is accepted.
    """
    checked = _strict_str(value, field_name=field_name)
    if whole_seconds_only:
        validate_timestamp_utc_seconds(checked, field_name=field_name)
    return parse_timestamp_utc_micros(checked, field_name=field_name, allow_whole_seconds=True)


@dataclass(frozen=True, slots=True)
class SmartAdsLiveReadActivationReceipt(_P1EnvelopeBase):
    """Closed P1 `smart_ads/smart_ads_live_read_activation_receipt/v1` eligibility-only envelope."""
    SCHEMA: ClassVar[str] = "smart_ads/smart_ads_live_read_activation_receipt/v1"
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema activation_id eligibility_only migration_run_context_locator wheel_build_provenance_locator"
        " wheel_digest legacy_seam_release_locator legacy_seam_release_digest consumer_repository"
        " consumer_commit_sha ibvi_ads_delegation_contract_locator ibvi_ads_delegation_contract_digest"
        " consumer_feature_flag_contract_locator consumer_feature_flag_contract_digest read_plane_scope"
        " approving_principal_ref legacy_step2_evidence_locator legacy_step2_evidence_digest"
        " issued_at_utc valid_until_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "smart_ads_live_read_activation_receipt"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "wheel_build_provenance_locator": _WHEEL_PROVENANCE_SCHEMA,
        "legacy_seam_release_locator": _LEGACY_SEAM_RELEASE_SCHEMA,
        "ibvi_ads_delegation_contract_locator": _DELEGATION_CONTRACT_SCHEMA,
        "consumer_feature_flag_contract_locator": _FEATURE_FLAG_CONTRACT_SCHEMA,
        "legacy_step2_evidence_locator": _LEGACY_STEP2_SCHEMA,
    })
    activation_id: str
    eligibility_only: bool
    migration_run_context_locator: ArtifactLocator
    wheel_build_provenance_locator: ArtifactLocator
    wheel_digest: str
    legacy_seam_release_locator: ArtifactLocator
    legacy_seam_release_digest: str
    consumer_repository: str
    consumer_commit_sha: str
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_digest: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    consumer_feature_flag_contract_digest: str
    read_plane_scope: str
    approving_principal_ref: str
    legacy_step2_evidence_locator: ArtifactLocator
    legacy_step2_evidence_digest: str
    issued_at_utc: str
    valid_until_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.activation_id, field_name=f"{label}.activation_id")
        require_literal_true(self.eligibility_only, field_name=f"{label}.eligibility_only")
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=RUN_CONTEXT_SCHEMA)
        _typed_locator(self.wheel_build_provenance_locator, field_name=f"{label}.wheel_build_provenance_locator", expected_type=_WHEEL_PROVENANCE_SCHEMA)
        require_sha256(self.wheel_digest, field_name=f"{label}.wheel_digest")
        self._validate_locator_digest_pairs(label)
        if _strict_str(self.consumer_repository, field_name=f"{label}.consumer_repository") != CONSUMER_REPOSITORY:
            raise ClosedValidationError(f"{label}.consumer_repository: expected {CONSUMER_REPOSITORY!r}")
        validate_hex40(_strict_str(self.consumer_commit_sha, field_name=f"{label}.consumer_commit_sha"), field_name=f"{label}.consumer_commit_sha")
        require_prefixed_ref(self.read_plane_scope, field_name=f"{label}.read_plane_scope", prefix="scope")
        require_prefixed_ref(self.approving_principal_ref, field_name=f"{label}.approving_principal_ref", prefix="principal")
        issued = require_utc_micros(self.issued_at_utc, field_name=f"{label}.issued_at_utc")
        valid_until = require_utc_micros(self.valid_until_utc, field_name=f"{label}.valid_until_utc")
        if issued >= valid_until:
            raise ClosedValidationError(f"{label}: issued_at_utc must precede valid_until_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _validate_locator_digest_pairs(self, label: str) -> None:
        pairs = (
            ("legacy_seam_release_locator", "legacy_seam_release_digest", _LEGACY_SEAM_RELEASE_SCHEMA),
            ("ibvi_ads_delegation_contract_locator", "ibvi_ads_delegation_contract_digest", _DELEGATION_CONTRACT_SCHEMA),
            ("consumer_feature_flag_contract_locator", "consumer_feature_flag_contract_digest", _FEATURE_FLAG_CONTRACT_SCHEMA),
            ("legacy_step2_evidence_locator", "legacy_step2_evidence_digest", _LEGACY_STEP2_SCHEMA),
        )
        for loc_field, digest_field, expected_type in pairs:
            _require_locator_digest_pair(
                getattr(self, loc_field), getattr(self, digest_field), expected_type=expected_type,
                loc_field=f"{label}.{loc_field}", digest_field=f"{label}.{digest_field}",
            )


@dataclass(frozen=True, slots=True)
class ReservationReconciliationRecord(_P1EnvelopeBase):
    """Closed P1 `smart_ads/reservation_reconciliation_record/v1` envelope (ADR-0001 §12.4)."""
    SCHEMA: ClassVar[str] = "smart_ads/reservation_reconciliation_record/v1"
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema reconciliation_id migration_run_context_locator quarantined_reservation_locator"
        " quarantined_reservation_digest quarantined_reservation_id quarantined_single_use_nonce"
        " quarantined_status in_doubt_reason deterministic_pre_effect never_reopened"
        " reconciliation_authority_ref reconciled_at_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "reservation_reconciliation_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "quarantined_reservation_locator": _RESERVATION_SCHEMA,
    })
    reconciliation_id: str
    migration_run_context_locator: ArtifactLocator
    quarantined_reservation_locator: ArtifactLocator
    quarantined_reservation_digest: str
    quarantined_reservation_id: str
    quarantined_single_use_nonce: str
    quarantined_status: str
    in_doubt_reason: str
    deterministic_pre_effect: bool
    never_reopened: bool
    reconciliation_authority_ref: str
    reconciled_at_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.reconciliation_id, field_name=f"{label}.reconciliation_id")
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=RUN_CONTEXT_SCHEMA)
        _require_locator_digest_pair(
            self.quarantined_reservation_locator, self.quarantined_reservation_digest, expected_type=_RESERVATION_SCHEMA,
            loc_field=f"{label}.quarantined_reservation_locator", digest_field=f"{label}.quarantined_reservation_digest",
        )
        _strict_id(self.quarantined_reservation_id, field_name=f"{label}.quarantined_reservation_id")
        _validate_nonce(self.quarantined_single_use_nonce, field_name=f"{label}.quarantined_single_use_nonce")
        if _strict_str(self.quarantined_status, field_name=f"{label}.quarantined_status") != QUARANTINED_STATUS:
            raise ClosedValidationError(f"{label}.quarantined_status: expected {QUARANTINED_STATUS!r}")
        self._validate_reason_and_flags(label)
        require_prefixed_ref(self.reconciliation_authority_ref, field_name=f"{label}.reconciliation_authority_ref", prefix="principal")
        require_utc_micros(self.reconciled_at_utc, field_name=f"{label}.reconciled_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _validate_reason_and_flags(self, label: str) -> None:
        reason = _strict_str(self.in_doubt_reason, field_name=f"{label}.in_doubt_reason")
        if reason not in RECONCILABLE_IN_DOUBT_REASONS:
            raise ClosedValidationError(f"{label}.in_doubt_reason: invalid {reason!r}")
        deterministic = _require_strict_bool(self.deterministic_pre_effect, field_name=f"{label}.deterministic_pre_effect")
        if deterministic != (reason != AMBIGUOUS_EXTERNAL_EFFECT):
            raise ClosedValidationError(
                f"{label}.deterministic_pre_effect: must be true iff in_doubt_reason != {AMBIGUOUS_EXTERNAL_EFFECT!r}"
            )
        require_literal_true(self.never_reopened, field_name=f"{label}.never_reopened")


__all__ = [
    "AMBIGUOUS_EXTERNAL_EFFECT", "CONSUMER_REPOSITORY", "QUARANTINED_STATUS", "RECONCILABLE_IN_DOUBT_REASONS",
    "RUN_CONTEXT_SCHEMA", "ReservationReconciliationRecord", "SmartAdsLiveReadActivationReceipt",
    "require_literal_true", "require_prefixed_ref", "require_sha256", "require_utc_micros",
]
