"""Closed Gate-4 freshness profile, verification record, `cutover_target` subject and cutover result (S15 Wave 1D).

Pure contract layer (stdlib ``collections.abc``/``dataclasses``/``types``/``typing`` + ``smart_ads.contracts.*``;
ADR-0001 §§12.3, 12.6-12.7). ``manifest_digest`` is the canonical ``manifest.integrity.content_digest`` (B3)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final, TypeVar

from smart_ads.contracts.activation_reconciliation import (
    CONSUMER_REPOSITORY, RUN_CONTEXT_SCHEMA, require_prefixed_ref, require_sha256, require_utc_micros,
)
from smart_ads.contracts.effects import (
    EffectProof, _P1EnvelopeBase, _reparse_p1, _require_locator_digest_pair, _safe_int, _sorted_locator_tuple,
    _split_p1_envelope, _strict_id, _strict_str, _SubjectBase, _typed_locator, _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.rollback_execution import _require_same_identity
from smart_ads.contracts.rollback_protocol import (
    CLOCK_ATTESTATION_SCHEMA, IBVI_ADS_DELEGATION_CONTRACT_SCHEMA, _require_exact_int, _require_exact_str,
)
from smart_ads.contracts.scalars import (
    ClosedValidationError, parse_timestamp_utc_micros, require_exact_keys, require_mapping,
    validate_envelope_timestamp_utc, validate_hex40, validate_timestamp_utc6,
)
from smart_ads.contracts.shadow_calendar import LIVE_CERTIFICATION_HEAD_SCHEMA
from smart_ads.contracts.shadow_proof_set import (
    CONSUMER_DEPLOYMENT_READBACK_SCHEMA, CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA, LEGACY_SEAM_RELEASE_SCHEMA,
    LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, _parse_locator,
)

_E = TypeVar("_E", bound="_Gate4EnvelopeBase")

# --- schema and policy constants ----------------------------------------------------------
GATE4_FRESHNESS_PROFILE_SCHEMA: Final[str] = "smart_ads/gate4_freshness_profile/v1"
GATE4_VERIFICATION_RECORD_SCHEMA: Final[str] = "smart_ads/gate4_verification_record/v1"
CUTOVER_EXECUTION_RESULT_SCHEMA: Final[str] = "smart_ads/cutover_execution_result/v1"
GATE4_CUTOVER_SCHEMAS: Final[tuple[str, ...]] = (GATE4_FRESHNESS_PROFILE_SCHEMA, GATE4_VERIFICATION_RECORD_SCHEMA,
                                                  CUTOVER_EXECUTION_RESULT_SCHEMA)
CUTOVER_TARGET_KIND: Final[str] = "cutover_target"
CUTOVER_ROUTING_TARGET: Final[str] = "/ibvi-ads"
GATE4_MAXIMUM_AGE_SECONDS: Final[int] = 300
GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS: Final[int] = 1000
GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS: Final[int] = 60
GATE4_VALID_UNTIL_DERIVATION_RULE: Final[str] = "min(verified_at_utc + 300s, certificate.valid_until_utc)"
_MAX_AGE_MICROS: Final[int] = GATE4_MAXIMUM_AGE_SECONDS * 1_000_000
_VERIFICATION_PASS: Final[str] = "PASS"
_CUTOVER_COMPLETED: Final[str] = "cutover_completed"

# Sibling S15 schema ids, pinned privately (cross-checked against `ADR_P1_DOMAIN_PREFIXES` by the tests).
_MANIFEST_SCHEMA: Final[str] = "smart_ads/migration_manifest/v1"
_MANIFEST_VALIDATION_SCHEMA: Final[str] = "smart_ads/manifest_validation_record/v1"
_READINESS_PAYLOAD_SCHEMA: Final[str] = "smart_ads/readiness_attestation_payload/v1"
_READINESS_ATTESTATION_SCHEMA: Final[str] = "smart_ads/readiness_attestation/v1"
_EFFECT_PROOF_SCHEMA: Final[str] = EffectProof.SCHEMA

CUTOVER_TARGET_KEYS: Final[frozenset[str]] = frozenset(
    "subject_kind migration_run_context_locator manifest_locator manifest_digest manifest_validation_record_locator"
    " manifest_validation_record_digest readiness_attestation_locator readiness_attestation_digest"
    " readiness_attestation_effect_proof_locator readiness_attestation_effect_proof_digest"
    " gate4_verification_record_locator gate4_verification_record_digest gate4_valid_until_utc"
    " legacy_seam_release_locator legacy_seam_release_digest tripartite_cutover_digest tenant_ref binding_ref"
    " consumer_repository consumer_commit_sha consumer_feature_flag_contract_locator"
    " ibvi_ads_delegation_contract_locator consumer_deployment_readback_locator consumer_deployment_readback_digest"
    " flag_key routing_target live_certification_head_locator live_certification_head_epoch"
    " live_certification_head_digest certified_fingerprint_digest live_certification_certificate_locator"
    " live_certification_certificate_valid_until_utc".split()
)
# `CutoverTarget` member -> `CutoverExecutionResult` field carrying the same identity (one-to-one names).
_SUBJECT_RESULT_PARITY: Final[tuple[str, ...]] = (
    "migration_run_context_locator", "gate4_verification_record_locator", "gate4_verification_record_digest",
    "tripartite_cutover_digest", "tenant_ref", "binding_ref", "consumer_repository", "consumer_commit_sha",
    "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator",
    "consumer_deployment_readback_locator", "consumer_deployment_readback_digest", "flag_key", "routing_target",
    "live_certification_head_locator", "live_certification_head_epoch", "live_certification_head_digest",
    "certified_fingerprint_digest",
)


# --- pure UTC helpers ---------------------------------------------------------------------
def _civil_from_days(days: int) -> tuple[int, int, int]:
    """Howard Hinnant's ``civil_from_days``: proleptic Gregorian (year, month, day) for days since 1970-01-01."""
    z = days + 719_468
    era = z // 146_097
    doe = z - era * 146_097
    yoe = (doe - doe // 1460 + doe // 36_524 - doe // 146_096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    return yoe + era * 400 + (1 if month <= 2 else 0), month, day


def _micros_to_utc6(micros: int) -> str:
    """Epoch microseconds -> canonical ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` (integer arithmetic only)."""
    seconds, frac = divmod(micros, 1_000_000)
    days, sod = divmod(seconds, 86_400)
    year, month, day = _civil_from_days(days)
    hour, rem = divmod(sod, 3600)
    minute, second = divmod(rem, 60)
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{frac:06d}Z"


def _utc6_micros(value: object, *, field_name: str) -> int:
    checked = validate_timestamp_utc6(_strict_str(value, field_name=field_name), field_name=field_name)
    return parse_timestamp_utc_micros(checked, field_name=field_name)


def _envelope_micros(value: object, *, field_name: str) -> int:
    checked = validate_envelope_timestamp_utc(_strict_str(value, field_name=field_name), field_name=field_name)
    return parse_timestamp_utc_micros(checked, field_name=field_name, allow_whole_seconds=True)


def compute_gate4_valid_until_utc(verified_at_utc: str, certificate_valid_until_utc: str) -> str:
    """``min(verified_at_utc + 300s, certificate.valid_until_utc)`` as a 6-digit-microsecond UTC timestamp."""
    verified = _utc6_micros(verified_at_utc, field_name="verified_at_utc")
    certificate = _envelope_micros(certificate_valid_until_utc, field_name="certificate_valid_until_utc")
    if verified >= certificate:
        raise ClosedValidationError("verified_at_utc: must precede certificate_valid_until_utc")
    return _micros_to_utc6(min(verified + _MAX_AGE_MICROS, certificate))


def _validate_consumer(repository: object, commit_sha: object, routing_target: object, *, label: str) -> None:
    _require_exact_str(repository, expected=CONSUMER_REPOSITORY, field_name=f"{label}.consumer_repository")
    validate_hex40(
        _strict_str(commit_sha, field_name=f"{label}.consumer_commit_sha"), field_name=f"{label}.consumer_commit_sha"
    )
    _require_exact_str(routing_target, expected=CUTOVER_ROUTING_TARGET, field_name=f"{label}.routing_target")


def _validate_pairs(obj: object, pairs: tuple[tuple[str, str], ...], types: Mapping[str, Any], *, label: str) -> None:
    for loc_field, digest_field in pairs:
        _require_locator_digest_pair(
            getattr(obj, loc_field), getattr(obj, digest_field), expected_type=types[loc_field],
            loc_field=f"{label}.{loc_field}", digest_field=f"{label}.{digest_field}",
        )


# --- P1 envelopes -------------------------------------------------------------------------
class _Gate4EnvelopeBase(_P1EnvelopeBase):
    """Declarative locator / locator-tuple parsing and validation over `_P1EnvelopeBase`."""
    __slots__ = ()
    _LOCATOR_TUPLE_FIELDS: ClassVar[frozenset[str]] = frozenset()

    @classmethod
    def from_dict(cls: type[_E], data: object, *, require_signed: bool = False) -> _E:
        label = cls._LABEL
        m, integrity = _split_p1_envelope(
            data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=label, require_signed=require_signed
        )
        kwargs: dict[str, Any] = {}
        for key in sorted(cls.CORE_KEYS - {"$schema"}):
            field_name = f"{label}.{key}"
            if key in cls._LOCATOR_FIELDS:
                kwargs[key] = _parse_locator(m[key], field_name=field_name, expected_type=cls._LOCATOR_FIELDS[key])
            elif key in cls._LOCATOR_TUPLE_FIELDS:
                if type(m[key]) is not list:
                    raise ClosedValidationError(f"{field_name}: expected JSON array")
                kwargs[key] = tuple(
                    _parse_locator(item, field_name=f"{field_name}[{idx}]", expected_type=None)
                    for idx, item in enumerate(m[key])
                )
            else:
                kwargs[key] = m[key]
        return cls(**kwargs, integrity=integrity)

    def _validate_locators(self) -> None:
        for name, expected in self._LOCATOR_FIELDS.items():
            _typed_locator(getattr(self, name), field_name=f"{self._LABEL}.{name}", expected_type=expected)


@dataclass(frozen=True, slots=True)
class Gate4FreshnessProfile(_Gate4EnvelopeBase):
    """Closed P1 ``smart_ads/gate4_freshness_profile/v1`` signed by the Gate-4 policy owner (9 core keys)."""
    SCHEMA: ClassVar[str] = GATE4_FRESHNESS_PROFILE_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema profile_id policy_owner maximum_age_seconds maximum_clock_uncertainty_ms"
        " maximum_cutover_dispatch_deadline_seconds valid_until_derivation_rule issued_at_utc valid_until_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "gate4_freshness_profile"
    _EXACT_INTS: ClassVar[Mapping[str, int]] = MappingProxyType({
        "maximum_age_seconds": GATE4_MAXIMUM_AGE_SECONDS,
        "maximum_clock_uncertainty_ms": GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS,
        "maximum_cutover_dispatch_deadline_seconds": GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS,
    })
    profile_id: str
    policy_owner: str
    maximum_age_seconds: int
    maximum_clock_uncertainty_ms: int
    maximum_cutover_dispatch_deadline_seconds: int
    valid_until_derivation_rule: str
    issued_at_utc: str
    valid_until_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.profile_id, field_name=f"{label}.profile_id")
        require_prefixed_ref(self.policy_owner, field_name=f"{label}.policy_owner", prefix="principal")
        for name, expected in self._EXACT_INTS.items():
            _require_exact_int(getattr(self, name), expected=expected, field_name=f"{label}.{name}")
        _require_exact_str(
            self.valid_until_derivation_rule, expected=GATE4_VALID_UNTIL_DERIVATION_RULE,
            field_name=f"{label}.valid_until_derivation_rule",
        )
        issued = require_utc_micros(self.issued_at_utc, field_name=f"{label}.issued_at_utc", whole_seconds_only=True)
        until = require_utc_micros(self.valid_until_utc, field_name=f"{label}.valid_until_utc", whole_seconds_only=True)
        if issued >= until:
            raise ClosedValidationError(f"{label}: issued_at_utc must precede valid_until_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


@dataclass(frozen=True, slots=True)
class Gate4VerificationRecord(_Gate4EnvelopeBase):
    """Closed, strictly non-authorizing P1 ``smart_ads/gate4_verification_record/v1`` (28 core keys)."""
    SCHEMA: ClassVar[str] = GATE4_VERIFICATION_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema verification_id migration_run_context_locator manifest_locator manifest_digest"
        " manifest_validation_record_locator manifest_validation_record_digest readiness_attestation_payload_locator"
        " readiness_attestation_locator readiness_attestation_effect_proof_locator live_certification_head_locator"
        " live_certification_head_epoch live_certification_head_digest live_certification_certificate_locator"
        " certified_fingerprint_digest legacy_seam_release_locator resolved_input_locator_set resolved_graph_digest"
        " tripartite_equality_digest effect_proof_set_digest verifier_build_digest verifier_profile_digest"
        " gate4_freshness_profile_locator gate4_freshness_profile_digest clock_attestation_locator verified_at_utc"
        " valid_until_utc verification_status".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "gate4_verification_record"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "manifest_locator": _MANIFEST_SCHEMA,
        "manifest_validation_record_locator": _MANIFEST_VALIDATION_SCHEMA,
        "readiness_attestation_payload_locator": _READINESS_PAYLOAD_SCHEMA,
        "readiness_attestation_locator": _READINESS_ATTESTATION_SCHEMA,
        "readiness_attestation_effect_proof_locator": _EFFECT_PROOF_SCHEMA,
        "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
        "live_certification_certificate_locator": LIVE_CERTIFICATION_CERTIFICATE_SCHEMA,
        "legacy_seam_release_locator": LEGACY_SEAM_RELEASE_SCHEMA,
        "gate4_freshness_profile_locator": GATE4_FRESHNESS_PROFILE_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _LOCATOR_TUPLE_FIELDS: ClassVar[frozenset[str]] = frozenset({"resolved_input_locator_set"})
    # The ten resolved inputs are every typed locator except the clock attestation.
    _RESOLVED_INPUT_FIELDS: ClassVar[tuple[str, ...]] = tuple(
        name for name in _LOCATOR_FIELDS if name != "clock_attestation_locator"
    )
    _PAIRS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("manifest_validation_record_locator", "manifest_validation_record_digest"),
        ("live_certification_head_locator", "live_certification_head_digest"),
        ("gate4_freshness_profile_locator", "gate4_freshness_profile_digest"),
    )
    _DIGEST_FIELDS: ClassVar[tuple[str, ...]] = (
        "manifest_digest", "certified_fingerprint_digest", "resolved_graph_digest", "tripartite_equality_digest",
        "effect_proof_set_digest", "verifier_build_digest", "verifier_profile_digest",
    )
    verification_id: str
    migration_run_context_locator: ArtifactLocator
    manifest_locator: ArtifactLocator
    manifest_digest: str
    manifest_validation_record_locator: ArtifactLocator
    manifest_validation_record_digest: str
    readiness_attestation_payload_locator: ArtifactLocator
    readiness_attestation_locator: ArtifactLocator
    readiness_attestation_effect_proof_locator: ArtifactLocator
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    live_certification_head_digest: str
    live_certification_certificate_locator: ArtifactLocator
    certified_fingerprint_digest: str
    legacy_seam_release_locator: ArtifactLocator
    resolved_input_locator_set: tuple[ArtifactLocator, ...]
    resolved_graph_digest: str
    tripartite_equality_digest: str
    effect_proof_set_digest: str
    verifier_build_digest: str
    verifier_profile_digest: str
    gate4_freshness_profile_locator: ArtifactLocator
    gate4_freshness_profile_digest: str
    clock_attestation_locator: ArtifactLocator
    verified_at_utc: str
    valid_until_utc: str
    verification_status: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.verification_id, field_name=f"{label}.verification_id")
        self._validate_locators()
        _validate_pairs(self, self._PAIRS, self._LOCATOR_FIELDS, label=label)
        for name in self._DIGEST_FIELDS:
            require_sha256(getattr(self, name), field_name=f"{label}.{name}")
        _safe_int(self.live_certification_head_epoch, field_name=f"{label}.live_certification_head_epoch", minimum=1)
        self._check_resolved_inputs(label)
        self._check_validity_window(label)
        _require_exact_str(
            self.verification_status, expected=_VERIFICATION_PASS, field_name=f"{label}.verification_status"
        )
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _check_resolved_inputs(self, label: str) -> None:
        field = f"{label}.resolved_input_locator_set"
        locs = _sorted_locator_tuple(self.resolved_input_locator_set, field_name=field)
        if len(locs) != len(self._RESOLVED_INPUT_FIELDS):
            raise ClosedValidationError(f"{field}: expected exactly {len(self._RESOLVED_INPUT_FIELDS)} locators")
        expected = {canonicalize_jcs(getattr(self, name).to_dict()) for name in self._RESOLVED_INPUT_FIELDS}
        if {canonicalize_jcs(loc.to_dict()) for loc in locs} != expected:
            raise ClosedValidationError(f"{field}: must equal the set of the ten bound input locators")
        object.__setattr__(self, "resolved_input_locator_set", locs)

    def _check_validity_window(self, label: str) -> None:
        verified = _utc6_micros(self.verified_at_utc, field_name=f"{label}.verified_at_utc")
        until = _utc6_micros(self.valid_until_utc, field_name=f"{label}.valid_until_utc")
        if not verified < until <= verified + _MAX_AGE_MICROS:
            raise ClosedValidationError(
                f"{label}.valid_until_utc: must satisfy verified_at_utc < valid_until_utc"
                f" <= verified_at_utc + {GATE4_MAXIMUM_AGE_SECONDS}s"
            )


_RESULT_LOCATOR_TYPES: Final[Mapping[str, str | None]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "gate4_verification_record_locator": GATE4_VERIFICATION_RECORD_SCHEMA,
    "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    "consumer_deployment_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
    "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
    "reservation_clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    "reservation_observed_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
    "reservation_observed_certificate_locator": LIVE_CERTIFICATION_CERTIFICATE_SCHEMA,
    "pre_io_clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    "pre_io_observed_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
    "pre_io_observed_certificate_locator": LIVE_CERTIFICATION_CERTIFICATE_SCHEMA,
})


@dataclass(frozen=True, slots=True)
class CutoverExecutionResult(_Gate4EnvelopeBase):
    """Closed P1 ``smart_ads/cutover_execution_result/v1`` with two-boundary (reservation / pre-I/O) evidence."""
    SCHEMA: ClassVar[str] = CUTOVER_EXECUTION_RESULT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema cutover_result_id migration_run_context_locator gate4_verification_record_locator"
        " gate4_verification_record_digest tripartite_cutover_digest tenant_ref binding_ref consumer_repository"
        " consumer_commit_sha consumer_feature_flag_contract_locator ibvi_ads_delegation_contract_locator"
        " consumer_deployment_readback_locator consumer_deployment_readback_digest flag_key routing_target"
        " live_certification_head_locator live_certification_head_epoch live_certification_head_digest"
        " certified_fingerprint_digest reservation_clock_attestation_locator reservation_observed_head_locator"
        " reservation_observed_certificate_locator pre_io_clock_attestation_locator pre_io_observed_head_locator"
        " pre_io_observed_certificate_locator effective_cutover_at_utc cutover_status".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "cutover_execution_result"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = _RESULT_LOCATOR_TYPES
    _PAIRS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("gate4_verification_record_locator", "gate4_verification_record_digest"),
        ("consumer_deployment_readback_locator", "consumer_deployment_readback_digest"),
        ("live_certification_head_locator", "live_certification_head_digest"),
    )
    cutover_result_id: str
    migration_run_context_locator: ArtifactLocator
    gate4_verification_record_locator: ArtifactLocator
    gate4_verification_record_digest: str
    tripartite_cutover_digest: str
    tenant_ref: str
    binding_ref: str
    consumer_repository: str
    consumer_commit_sha: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    consumer_deployment_readback_locator: ArtifactLocator
    consumer_deployment_readback_digest: str
    flag_key: str
    routing_target: str
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    live_certification_head_digest: str
    certified_fingerprint_digest: str
    reservation_clock_attestation_locator: ArtifactLocator
    reservation_observed_head_locator: ArtifactLocator
    reservation_observed_certificate_locator: ArtifactLocator
    pre_io_clock_attestation_locator: ArtifactLocator
    pre_io_observed_head_locator: ArtifactLocator
    pre_io_observed_certificate_locator: ArtifactLocator
    effective_cutover_at_utc: str
    cutover_status: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.cutover_result_id, field_name=f"{label}.cutover_result_id")
        self._validate_locators()
        _validate_pairs(self, self._PAIRS, self._LOCATOR_FIELDS, label=label)
        require_sha256(self.tripartite_cutover_digest, field_name=f"{label}.tripartite_cutover_digest")
        require_sha256(self.certified_fingerprint_digest, field_name=f"{label}.certified_fingerprint_digest")
        require_prefixed_ref(self.tenant_ref, field_name=f"{label}.tenant_ref", prefix="tenant")
        require_prefixed_ref(self.binding_ref, field_name=f"{label}.binding_ref", prefix="binding")
        _validate_consumer(self.consumer_repository, self.consumer_commit_sha, self.routing_target, label=label)
        _strict_id(self.flag_key, field_name=f"{label}.flag_key")
        _safe_int(self.live_certification_head_epoch, field_name=f"{label}.live_certification_head_epoch", minimum=1)
        reservation_clock, pre_io_clock = self.reservation_clock_attestation_locator, self.pre_io_clock_attestation_locator
        if canonicalize_jcs(reservation_clock.to_dict()) == canonicalize_jcs(pre_io_clock.to_dict()):
            raise ClosedValidationError(
                f"{label}.pre_io_clock_attestation_locator: must differ from reservation_clock_attestation_locator"
            )
        _utc6_micros(self.effective_cutover_at_utc, field_name=f"{label}.effective_cutover_at_utc")
        _require_exact_str(self.cutover_status, expected=_CUTOVER_COMPLETED, field_name=f"{label}.cutover_status")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


# --- `cutover_target` effect subject ------------------------------------------------------
_TARGET_LOCATOR_TYPES: Final[Mapping[str, str]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "manifest_locator": _MANIFEST_SCHEMA,
    "manifest_validation_record_locator": _MANIFEST_VALIDATION_SCHEMA,
    "readiness_attestation_locator": _READINESS_ATTESTATION_SCHEMA,
    "readiness_attestation_effect_proof_locator": _EFFECT_PROOF_SCHEMA,
    "gate4_verification_record_locator": GATE4_VERIFICATION_RECORD_SCHEMA,
    "legacy_seam_release_locator": LEGACY_SEAM_RELEASE_SCHEMA,
    "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    "consumer_deployment_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
    "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
    "live_certification_certificate_locator": LIVE_CERTIFICATION_CERTIFICATE_SCHEMA,
})
# Every `(locator, digest)` pair except `manifest_digest` (the canonical manifest identity, B3).
_TARGET_PAIRS: Final[tuple[tuple[str, str], ...]] = (
    ("manifest_validation_record_locator", "manifest_validation_record_digest"),
    ("readiness_attestation_locator", "readiness_attestation_digest"),
    ("readiness_attestation_effect_proof_locator", "readiness_attestation_effect_proof_digest"),
    ("gate4_verification_record_locator", "gate4_verification_record_digest"),
    ("legacy_seam_release_locator", "legacy_seam_release_digest"),
    ("consumer_deployment_readback_locator", "consumer_deployment_readback_digest"),
    ("live_certification_head_locator", "live_certification_head_digest"),
)


def _subject_locator(raw: object, *, field_name: str, expected_type: str) -> ArtifactLocator:
    if type(raw) is ArtifactLocator:
        return _typed_locator(raw, field_name=field_name, expected_type=expected_type)
    return _parse_locator(raw, field_name=field_name, expected_type=expected_type)


@dataclass(frozen=True, slots=True)
class CutoverTarget(_SubjectBase):
    """Closed ADR §12.3 ``cutover_target`` effect subject (exactly 32 keys)."""
    KEYS: ClassVar[frozenset[str]] = CUTOVER_TARGET_KEYS
    _LABEL: ClassVar[str] = "cutover_target"
    subject_kind: str
    migration_run_context_locator: ArtifactLocator
    manifest_locator: ArtifactLocator
    manifest_digest: str
    manifest_validation_record_locator: ArtifactLocator
    manifest_validation_record_digest: str
    readiness_attestation_locator: ArtifactLocator
    readiness_attestation_digest: str
    readiness_attestation_effect_proof_locator: ArtifactLocator
    readiness_attestation_effect_proof_digest: str
    gate4_verification_record_locator: ArtifactLocator
    gate4_verification_record_digest: str
    gate4_valid_until_utc: str
    legacy_seam_release_locator: ArtifactLocator
    legacy_seam_release_digest: str
    tripartite_cutover_digest: str
    tenant_ref: str
    binding_ref: str
    consumer_repository: str
    consumer_commit_sha: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    consumer_deployment_readback_locator: ArtifactLocator
    consumer_deployment_readback_digest: str
    flag_key: str
    routing_target: str
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    live_certification_head_digest: str
    certified_fingerprint_digest: str
    live_certification_certificate_locator: ArtifactLocator
    live_certification_certificate_valid_until_utc: str

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> CutoverTarget:
        lbl = label or cls._LABEL
        m = require_exact_keys(require_mapping(data, label=lbl), cls.KEYS, label=lbl)
        kwargs: dict[str, Any] = dict(m)
        for name, expected_type in _TARGET_LOCATOR_TYPES.items():
            kwargs[name] = _subject_locator(m[name], field_name=f"{lbl}.{name}", expected_type=expected_type)
        return cls(**kwargs)

    def __post_init__(self) -> None:
        label = self._LABEL
        _require_exact_str(self.subject_kind, expected=CUTOVER_TARGET_KIND, field_name=f"{label}.subject_kind")
        for name, expected_type in _TARGET_LOCATOR_TYPES.items():
            _typed_locator(getattr(self, name), field_name=f"{label}.{name}", expected_type=expected_type)
        _validate_pairs(self, _TARGET_PAIRS, _TARGET_LOCATOR_TYPES, label=label)
        require_sha256(self.manifest_digest, field_name=f"{label}.manifest_digest")
        require_sha256(self.tripartite_cutover_digest, field_name=f"{label}.tripartite_cutover_digest")
        require_sha256(self.certified_fingerprint_digest, field_name=f"{label}.certified_fingerprint_digest")
        require_prefixed_ref(self.tenant_ref, field_name=f"{label}.tenant_ref", prefix="tenant")
        require_prefixed_ref(self.binding_ref, field_name=f"{label}.binding_ref", prefix="binding")
        _validate_consumer(self.consumer_repository, self.consumer_commit_sha, self.routing_target, label=label)
        _strict_id(self.flag_key, field_name=f"{label}.flag_key")
        _safe_int(self.live_certification_head_epoch, field_name=f"{label}.live_certification_head_epoch", minimum=1)
        gate4_until = _utc6_micros(self.gate4_valid_until_utc, field_name=f"{label}.gate4_valid_until_utc")
        certificate_until = _envelope_micros(
            self.live_certification_certificate_valid_until_utc,
            field_name=f"{label}.live_certification_certificate_valid_until_utc",
        )
        if gate4_until > certificate_until:
            raise ClosedValidationError(
                f"{label}.gate4_valid_until_utc: must not exceed live_certification_certificate_valid_until_utc"
            )


def validate_cutover_target_subject(
    subject: Mapping[str, Any] | CutoverTarget, cutover_result: CutoverExecutionResult | None = None
) -> CutoverTarget:
    """Enforce the closed 32-key ``cutover_target`` subject (mapping or re-validated `CutoverTarget`) and, if
    given, exact identity parity with ``cutover_result``; returns the parsed subject."""
    label = "cutover_target_subject"
    if isinstance(subject, CutoverTarget):
        if type(subject) is not CutoverTarget:
            raise ClosedValidationError(f"{label}: expected CutoverTarget, got {type(subject).__name__}")
        subject = subject.to_dict()
    parsed = CutoverTarget.from_dict(subject, label=label)
    if cutover_result is None:
        return parsed
    checked = _reparse_p1(cutover_result, CutoverExecutionResult, label=f"{label}.cutover_result")
    for name in _SUBJECT_RESULT_PARITY:
        _require_same_identity(
            getattr(parsed, name), getattr(checked, name),
            message=f"{label}.{name}: does not match cutover_execution_result.{name}",
        )
    return parsed


__all__ = [
    "CUTOVER_EXECUTION_RESULT_SCHEMA", "CUTOVER_ROUTING_TARGET", "CUTOVER_TARGET_KEYS", "CUTOVER_TARGET_KIND",
    "CutoverExecutionResult", "CutoverTarget", "GATE4_CUTOVER_SCHEMAS", "GATE4_FRESHNESS_PROFILE_SCHEMA",
    "GATE4_MAXIMUM_AGE_SECONDS", "GATE4_MAXIMUM_CLOCK_UNCERTAINTY_MS",
    "GATE4_MAXIMUM_CUTOVER_DISPATCH_DEADLINE_SECONDS", "GATE4_VALID_UNTIL_DERIVATION_RULE",
    "GATE4_VERIFICATION_RECORD_SCHEMA", "Gate4FreshnessProfile", "Gate4VerificationRecord",
    "compute_gate4_valid_until_utc", "validate_cutover_target_subject",
]
