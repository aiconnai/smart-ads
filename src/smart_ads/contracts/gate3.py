"""Closed Gate-3 freshness profile, evidence packet and selection receipt contracts (ADR-0001 §5.3).

Pure contract layer: imports only stdlib and ``smart_ads.contracts.{effects,git_provenance,jcs,scalars}``.
The certification fingerprint mirrors the wire shape of
``reconciliation/bundle_executions.py:Gate3CertificationFingerprint`` without importing it.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, ClassVar, Final

from smart_ads.contracts.effects import (
    _P1EnvelopeBase,
    _loc_from,
    _require_json_list,
    _require_locator_digest_pair,
    _sorted_locator_tuple,
    _split_p1_envelope,
    _strict_id,
    _strict_str,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.git_provenance import GitArtifactProvenance
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, jcs_sha256
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    parse_timestamp_utc_micros,
    require_exact_keys,
    validate_envelope_timestamp_utc,
    validate_opaque_ref,
    validate_sha256_prefixed,
    validate_timestamp_utc_seconds,
)

FRESHNESS_PROFILE_SCHEMA: Final[str] = "smart_ads/gate3_freshness_profile/v1"
EVIDENCE_PACKET_SCHEMA: Final[str] = "smart_ads/gate3_evidence_packet/v1"
SELECTION_RECEIPT_SCHEMA: Final[str] = "smart_ads/gate3_selection_receipt/v1"
_RUN_CONTEXT_SCHEMA: Final[str] = "smart_ads/migration_run_context/v1"
_DRIVER_CONTRACT_SCHEMA: Final[str] = "smart_ads/pipeboard_phase1_contract/v1"
_GIT_PROVENANCE_SCHEMA: Final[str] = GitArtifactProvenance.SCHEMA

MAXIMUM_AGE_SECONDS: Final[int] = 900
MAXIMUM_CLOCK_UNCERTAINTY_MS: Final[int] = 1000
MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS: Final[int] = 60
_MAX_AGE_MICROS: Final[int] = MAXIMUM_AGE_SECONDS * 1_000_000

SELECTION_ROLES: Final[frozenset[str]] = frozenset({"certification", "operational_renewal"})
IMPLEMENTATION_KINDS: Final[frozenset[str]] = frozenset({"official_sdk", "direct_rest"})
_API_VERSION_RE: Final[re.Pattern[str]] = re.compile(r"\Av[0-9]+(?:\.[0-9]+)*\Z")
_FINGERPRINT_DIGEST_MEMBERS: Final[tuple[str, ...]] = (
    "reference_client_identity_digest",
    "official_source_locators_digest",
    "candidate_driver_contract_digest",
    "canonical_query_digest",
    "parser_code_digest",
    "adapter_code_digest",
    "mapping_rules_digest",
    "schema_bundle_digest",
    "resource_mapping_contract_digest",
)


# ---------------------------------------------------------------------------
# Scalar helpers
# ---------------------------------------------------------------------------


def _sha256(value: object, *, field_name: str) -> str:
    return validate_sha256_prefixed(_strict_str(value, field_name=field_name), field_name=field_name)


def _prefixed_ref(value: object, *, field_name: str, prefix: str) -> str:
    return validate_opaque_ref(
        _strict_str(value, field_name=field_name), field_name=field_name, expected_prefix=prefix
    )


def _api_version(value: object, *, field_name: str) -> str:
    checked = _strict_str(value, field_name=field_name)
    if _API_VERSION_RE.fullmatch(checked) is None:
        raise ClosedValidationError(f"{field_name}: expected Meta API version v<N>(.<N>)*, got {checked!r}")
    return checked


def _exact_int(value: object, *, field_name: str, expected: int) -> int:
    if type(value) is not int or value != expected:
        raise ClosedValidationError(f"{field_name}: expected exact int {expected}, got {value!r}")
    return value


def _whole_second_utc(value: object, *, field_name: str) -> int:
    validate_timestamp_utc_seconds(_strict_str(value, field_name=field_name), field_name=field_name)
    return parse_timestamp_utc_micros(value, field_name=field_name, allow_whole_seconds=True)


def _require_validity_window(revalidated: object, valid_until: object, *, label: str) -> None:
    start = _whole_second_utc(revalidated, field_name=f"{label}.revalidated_at_utc")
    end = _whole_second_utc(valid_until, field_name=f"{label}.valid_until_utc")
    if end - start != _MAX_AGE_MICROS:
        raise ClosedValidationError(
            f"{label}.valid_until_utc: must equal revalidated_at_utc + {MAXIMUM_AGE_SECONDS}s"
        )


def _sorted_versions(values: object, *, field_name: str) -> tuple[str, ...]:
    if not isinstance(values, (list, tuple)):
        raise ClosedValidationError(f"{field_name}: expected list or tuple of version strings")
    items = tuple(_api_version(v, field_name=f"{field_name}[]") for v in values)
    if not items:
        raise ClosedValidationError(f"{field_name}: must not be empty")
    keys = [v.encode("utf-8") for v in items]
    if any(left >= right for left, right in zip(keys, keys[1:])):
        raise ClosedValidationError(f"{field_name}: must be strictly sorted unique by raw UTF-8 bytes")
    return items


def official_source_locators_digest(locators: tuple[ArtifactLocator, ...]) -> str:
    """ADR §5.3: ``sha256(RFC8785(L_off))`` over the ordered six-member locator objects."""
    return jcs_sha256([loc.to_dict() for loc in locators])


def supported_versions_observed_digest(versions: tuple[str, ...]) -> str:
    """Spec §2.2: ``jcs_sha256(list(supported_versions))``."""
    return jcs_sha256(list(versions))


# ---------------------------------------------------------------------------
# Value objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Gate3ReferenceClientIdentity:
    """Closed three-member ``reference_client_identity`` (exact SDK package or direct-REST client)."""

    KEYS: ClassVar[frozenset[str]] = frozenset({"client_name", "client_version", "package_or_binary_digest"})

    client_name: str
    client_version: str
    package_or_binary_digest: str

    def __post_init__(self) -> None:
        label = "reference_client_identity"
        _strict_id(self.client_name, field_name=f"{label}.client_name")
        _strict_id(self.client_version, field_name=f"{label}.client_version")
        _sha256(self.package_or_binary_digest, field_name=f"{label}.package_or_binary_digest")

    def to_dict(self) -> dict[str, str]:
        return {
            "client_name": self.client_name,
            "client_version": self.client_version,
            "package_or_binary_digest": self.package_or_binary_digest,
        }

    def digest(self) -> str:
        return jcs_sha256(self.to_dict())

    @classmethod
    def from_dict(cls, data: object) -> Gate3ReferenceClientIdentity:
        m = require_exact_keys(data, cls.KEYS, label="reference_client_identity")
        return cls(m["client_name"], m["client_version"], m["package_or_binary_digest"])


@dataclass(frozen=True, slots=True)
class Gate3CertificationFingerprintContract:
    """Closed eleven-member ``certification_fingerprint`` (wire-identical to the 7B fingerprint)."""

    KEYS: ClassVar[tuple[str, ...]] = (
        "selected_meta_api_version",
        *_FINGERPRINT_DIGEST_MEMBERS,
        "authorized_certification_scope",
    )

    selected_meta_api_version: str
    reference_client_identity_digest: str
    official_source_locators_digest: str
    candidate_driver_contract_digest: str
    canonical_query_digest: str
    parser_code_digest: str
    adapter_code_digest: str
    mapping_rules_digest: str
    schema_bundle_digest: str
    resource_mapping_contract_digest: str
    authorized_certification_scope: str

    def __post_init__(self) -> None:
        label = "certification_fingerprint"
        _api_version(self.selected_meta_api_version, field_name=f"{label}.selected_meta_api_version")
        for name in _FINGERPRINT_DIGEST_MEMBERS:
            _sha256(getattr(self, name), field_name=f"{label}.{name}")
        _prefixed_ref(
            self.authorized_certification_scope,
            field_name=f"{label}.authorized_certification_scope",
            prefix="scope",
        )

    def to_dict(self) -> dict[str, str]:
        return {name: getattr(self, name) for name in self.KEYS}

    def digest(self) -> str:
        return jcs_sha256(self.to_dict())

    @classmethod
    def from_dict(cls, data: object) -> Gate3CertificationFingerprintContract:
        m = require_exact_keys(data, frozenset(cls.KEYS), label="certification_fingerprint")
        return cls(**{name: m[name] for name in cls.KEYS})


def _typed_value(value: object, cls: type[Any], *, field_name: str) -> Any:
    if type(value) is not cls:
        raise ClosedValidationError(f"{field_name}: expected {cls.__name__}, got {type(value).__name__}")
    return cls.from_dict(value.to_dict())


# ---------------------------------------------------------------------------
# P1 envelopes
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Gate3FreshnessProfile(_P1EnvelopeBase):
    """Closed P1 ``smart_ads/gate3_freshness_profile/v1`` signed by the Gate-3 policy owner."""

    SCHEMA: ClassVar[str] = FRESHNESS_PROFILE_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema profile_id policy_owner maximum_age_seconds maximum_clock_uncertainty_ms "
        "maximum_provider_dispatch_deadline_seconds issued_at_utc valid_until_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "gate3_freshness_profile"

    profile_id: str
    policy_owner: str
    maximum_age_seconds: int
    maximum_clock_uncertainty_ms: int
    maximum_provider_dispatch_deadline_seconds: int
    issued_at_utc: str
    valid_until_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.profile_id, field_name=f"{label}.profile_id")
        _prefixed_ref(self.policy_owner, field_name=f"{label}.policy_owner", prefix="principal")
        _exact_int(self.maximum_age_seconds, field_name=f"{label}.maximum_age_seconds", expected=MAXIMUM_AGE_SECONDS)
        _exact_int(
            self.maximum_clock_uncertainty_ms,
            field_name=f"{label}.maximum_clock_uncertainty_ms",
            expected=MAXIMUM_CLOCK_UNCERTAINTY_MS,
        )
        _exact_int(
            self.maximum_provider_dispatch_deadline_seconds,
            field_name=f"{label}.maximum_provider_dispatch_deadline_seconds",
            expected=MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS,
        )
        issued = validate_envelope_timestamp_utc(self.issued_at_utc, field_name=f"{label}.issued_at_utc")
        until = validate_envelope_timestamp_utc(self.valid_until_utc, field_name=f"{label}.valid_until_utc")
        if parse_timestamp_utc_micros(issued, allow_whole_seconds=True) >= parse_timestamp_utc_micros(
            until, allow_whole_seconds=True
        ):
            raise ClosedValidationError(f"{label}: issued_at_utc must precede valid_until_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> Gate3FreshnessProfile:
        m, integrity = _split_p1_envelope(
            data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls._LABEL, require_signed=require_signed
        )
        return cls(**{k: m[k] for k in cls.CORE_KEYS if k != "$schema"}, integrity=integrity)


@dataclass(frozen=True, slots=True)
class Gate3EvidencePacket(_P1EnvelopeBase):
    """Closed P1 ``smart_ads/gate3_evidence_packet/v1`` binding ``L_off`` and observed versions."""

    SCHEMA: ClassVar[str] = EVIDENCE_PACKET_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator freshness_profile_locator authorized_certification_scope "
        "canonical_query_digest candidate_driver_contract_locator candidate_driver_contract_digest "
        "official_source_locators official_source_locators_digest supported_versions "
        "supported_versions_observed_digest revalidated_at_utc valid_until_utc verifier_principal_ref".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "gate3_evidence_packet"

    migration_run_context_locator: ArtifactLocator
    freshness_profile_locator: ArtifactLocator
    authorized_certification_scope: str
    canonical_query_digest: str
    candidate_driver_contract_locator: ArtifactLocator
    candidate_driver_contract_digest: str
    official_source_locators: tuple[ArtifactLocator, ...]
    official_source_locators_digest: str
    supported_versions: tuple[str, ...]
    supported_versions_observed_digest: str
    revalidated_at_utc: str
    valid_until_utc: str
    verifier_principal_ref: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=_RUN_CONTEXT_SCHEMA)
        _typed_locator(self.freshness_profile_locator, field_name=f"{label}.freshness_profile_locator", expected_type=FRESHNESS_PROFILE_SCHEMA)
        _prefixed_ref(self.authorized_certification_scope, field_name=f"{label}.authorized_certification_scope", prefix="scope")
        _sha256(self.canonical_query_digest, field_name=f"{label}.canonical_query_digest")
        _require_locator_digest_pair(
            self.candidate_driver_contract_locator, self.candidate_driver_contract_digest,
            expected_type=_DRIVER_CONTRACT_SCHEMA,
            loc_field=f"{label}.candidate_driver_contract_locator",
            digest_field=f"{label}.candidate_driver_contract_digest",
        )
        self._check_official_sources(label)
        self._check_supported_versions(label)
        _require_validity_window(self.revalidated_at_utc, self.valid_until_utc, label=label)
        _prefixed_ref(self.verifier_principal_ref, field_name=f"{label}.verifier_principal_ref", prefix="principal")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _check_official_sources(self, label: str) -> None:
        locs = _sorted_locator_tuple(
            self.official_source_locators,
            field_name=f"{label}.official_source_locators",
            expected_type=_GIT_PROVENANCE_SCHEMA,
        )
        object.__setattr__(self, "official_source_locators", locs)
        field = f"{label}.official_source_locators_digest"
        if _sha256(self.official_source_locators_digest, field_name=field) != official_source_locators_digest(locs):
            raise ClosedValidationError(f"{field}: does not match recomputed RFC 8785 digest of L_off")

    def _check_supported_versions(self, label: str) -> None:
        versions = _sorted_versions(self.supported_versions, field_name=f"{label}.supported_versions")
        object.__setattr__(self, "supported_versions", versions)
        field = f"{label}.supported_versions_observed_digest"
        if _sha256(self.supported_versions_observed_digest, field_name=field) != supported_versions_observed_digest(versions):
            raise ClosedValidationError(f"{field}: does not match recomputed digest of supported_versions")

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> Gate3EvidencePacket:
        m, integrity = _split_p1_envelope(
            data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls._LABEL, require_signed=require_signed
        )
        raw_locs = _require_json_list(m, "official_source_locators", label=cls._LABEL)
        raw_versions = _require_json_list(m, "supported_versions", label=cls._LABEL)
        scalars = (
            "authorized_certification_scope canonical_query_digest candidate_driver_contract_digest "
            "official_source_locators_digest supported_versions_observed_digest revalidated_at_utc "
            "valid_until_utc verifier_principal_ref".split()
        )
        return cls(
            migration_run_context_locator=_loc_from(m, "migration_run_context_locator", _RUN_CONTEXT_SCHEMA),
            freshness_profile_locator=_loc_from(m, "freshness_profile_locator", FRESHNESS_PROFILE_SCHEMA),
            candidate_driver_contract_locator=_loc_from(m, "candidate_driver_contract_locator", _DRIVER_CONTRACT_SCHEMA),
            official_source_locators=tuple(
                ArtifactLocator.from_dict(r, expected_type=_GIT_PROVENANCE_SCHEMA) for r in raw_locs
            ),
            supported_versions=tuple(raw_versions),
            integrity=integrity,
            **{k: m[k] for k in scalars},
        )


@dataclass(frozen=True, slots=True)
class Gate3SelectionReceipt(_P1EnvelopeBase):
    """Closed P1 ``smart_ads/gate3_selection_receipt/v1`` (ADR-0001 §5.3, 19 core members)."""

    SCHEMA: ClassVar[str] = SELECTION_RECEIPT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SELECTION_RECEIPT_SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator selected_meta_api_version implementation_kind "
        "reference_client_identity selection_status selection_role certification_selection_locator "
        "certification_fingerprint revalidated_at_utc maximum_age_seconds valid_until_utc "
        "freshness_profile_locator candidate_driver_contract_locator candidate_driver_contract_digest "
        "canonical_query_digest authorized_certification_scope evidence_packet_locator "
        "supported_versions_observed_digest".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "gate3_selection_receipt"

    migration_run_context_locator: ArtifactLocator
    selected_meta_api_version: str
    implementation_kind: str
    reference_client_identity: Gate3ReferenceClientIdentity
    selection_status: str
    selection_role: str
    certification_selection_locator: ArtifactLocator | None
    certification_fingerprint: Gate3CertificationFingerprintContract
    revalidated_at_utc: str
    maximum_age_seconds: int
    valid_until_utc: str
    freshness_profile_locator: ArtifactLocator
    candidate_driver_contract_locator: ArtifactLocator
    candidate_driver_contract_digest: str
    canonical_query_digest: str
    authorized_certification_scope: str
    evidence_packet_locator: ArtifactLocator
    supported_versions_observed_digest: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=_RUN_CONTEXT_SCHEMA)
        _api_version(self.selected_meta_api_version, field_name=f"{label}.selected_meta_api_version")
        if _strict_str(self.implementation_kind, field_name=f"{label}.implementation_kind") not in IMPLEMENTATION_KINDS:
            raise ClosedValidationError(f"{label}.implementation_kind: expected one of {sorted(IMPLEMENTATION_KINDS)}")
        _typed_value(self.reference_client_identity, Gate3ReferenceClientIdentity, field_name=f"{label}.reference_client_identity")
        if _strict_str(self.selection_status, field_name=f"{label}.selection_status") != "selected":
            raise ClosedValidationError(f"{label}.selection_status: expected 'selected'")
        self._check_role(label)
        _typed_value(self.certification_fingerprint, Gate3CertificationFingerprintContract, field_name=f"{label}.certification_fingerprint")
        _exact_int(self.maximum_age_seconds, field_name=f"{label}.maximum_age_seconds", expected=MAXIMUM_AGE_SECONDS)
        _require_validity_window(self.revalidated_at_utc, self.valid_until_utc, label=label)
        _typed_locator(self.freshness_profile_locator, field_name=f"{label}.freshness_profile_locator", expected_type=FRESHNESS_PROFILE_SCHEMA)
        _require_locator_digest_pair(
            self.candidate_driver_contract_locator, self.candidate_driver_contract_digest,
            expected_type=_DRIVER_CONTRACT_SCHEMA,
            loc_field=f"{label}.candidate_driver_contract_locator",
            digest_field=f"{label}.candidate_driver_contract_digest",
        )
        _sha256(self.canonical_query_digest, field_name=f"{label}.canonical_query_digest")
        _prefixed_ref(self.authorized_certification_scope, field_name=f"{label}.authorized_certification_scope", prefix="scope")
        _typed_locator(self.evidence_packet_locator, field_name=f"{label}.evidence_packet_locator", expected_type=EVIDENCE_PACKET_SCHEMA)
        _sha256(self.supported_versions_observed_digest, field_name=f"{label}.supported_versions_observed_digest")
        self._check_fingerprint_consistency(label)
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def _check_role(self, label: str) -> None:
        role = _strict_str(self.selection_role, field_name=f"{label}.selection_role")
        if role not in SELECTION_ROLES:
            raise ClosedValidationError(f"{label}.selection_role: expected one of {sorted(SELECTION_ROLES)}, got {role!r}")
        field = f"{label}.certification_selection_locator"
        if role == "certification":
            if self.certification_selection_locator is not None:
                raise ClosedValidationError(f"{field}: must be null for selection_role 'certification'")
            return
        if self.certification_selection_locator is None:
            raise ClosedValidationError(f"{field}: required for selection_role 'operational_renewal'")
        _typed_locator(self.certification_selection_locator, field_name=field, expected_type=SELECTION_RECEIPT_SCHEMA)

    def _check_fingerprint_consistency(self, label: str) -> None:
        fp = self.certification_fingerprint
        pairs = (
            ("selected_meta_api_version", self.selected_meta_api_version),
            ("reference_client_identity_digest", self.reference_client_identity.digest()),
            ("candidate_driver_contract_digest", self.candidate_driver_contract_digest),
            ("canonical_query_digest", self.canonical_query_digest),
            ("authorized_certification_scope", self.authorized_certification_scope),
        )
        for member, expected in pairs:
            if getattr(fp, member) != expected:
                raise ClosedValidationError(
                    f"{label}.certification_fingerprint.{member}: inconsistent with the receipt"
                )

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> Gate3SelectionReceipt:
        m, integrity = _split_p1_envelope(
            data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls._LABEL, require_signed=require_signed
        )
        raw_cert = m["certification_selection_locator"]
        locators = {
            "migration_run_context_locator": _RUN_CONTEXT_SCHEMA,
            "freshness_profile_locator": FRESHNESS_PROFILE_SCHEMA,
            "candidate_driver_contract_locator": _DRIVER_CONTRACT_SCHEMA,
            "evidence_packet_locator": EVIDENCE_PACKET_SCHEMA,
        }
        scalars = (
            "selected_meta_api_version implementation_kind selection_status selection_role "
            "revalidated_at_utc maximum_age_seconds valid_until_utc candidate_driver_contract_digest "
            "canonical_query_digest authorized_certification_scope supported_versions_observed_digest".split()
        )
        return cls(
            reference_client_identity=Gate3ReferenceClientIdentity.from_dict(m["reference_client_identity"]),
            certification_fingerprint=Gate3CertificationFingerprintContract.from_dict(m["certification_fingerprint"]),
            certification_selection_locator=(
                None if raw_cert is None
                else ArtifactLocator.from_dict(raw_cert, expected_type=SELECTION_RECEIPT_SCHEMA)
            ),
            integrity=integrity,
            **{k: _loc_from(m, k, t) for k, t in locators.items()},
            **{k: m[k] for k in scalars},
        )

    def to_resolved_state_dict(self, locator: ArtifactLocator) -> dict[str, Any]:
        """Keyword arguments for ``ports.cell_runtime.ResolvedGate3SelectionState`` bound to ``locator``."""
        checked = _typed_locator(locator, field_name="locator", expected_type=SELECTION_RECEIPT_SCHEMA)
        if checked != self.locator():
            raise ClosedValidationError("locator: does not address this gate3_selection_receipt")
        fp = self.certification_fingerprint
        return {
            "locator": checked,
            "selection_role": self.selection_role,
            "revalidated_at_utc": self.revalidated_at_utc,
            "valid_until_utc": self.valid_until_utc,
            "candidate_driver_contract_digest": self.candidate_driver_contract_digest,
            "canonical_query_digest": self.canonical_query_digest,
            "schema_bundle_digest": fp.schema_bundle_digest,
            "resource_mapping_contract_digest": fp.resource_mapping_contract_digest,
            "authorized_certification_scope": self.authorized_certification_scope,
            "certification_fingerprint_digest": fp.digest(),
            "maximum_age_seconds": MAXIMUM_AGE_SECONDS,
            "maximum_clock_uncertainty_ms": MAXIMUM_CLOCK_UNCERTAINTY_MS,
            "maximum_provider_dispatch_deadline_seconds": MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS,
        }


__all__ = [
    "EVIDENCE_PACKET_SCHEMA",
    "FRESHNESS_PROFILE_SCHEMA",
    "IMPLEMENTATION_KINDS",
    "MAXIMUM_AGE_SECONDS",
    "MAXIMUM_CLOCK_UNCERTAINTY_MS",
    "MAXIMUM_PROVIDER_DISPATCH_DEADLINE_SECONDS",
    "SELECTION_RECEIPT_SCHEMA",
    "SELECTION_ROLES",
    "Gate3CertificationFingerprintContract",
    "Gate3EvidencePacket",
    "Gate3FreshnessProfile",
    "Gate3ReferenceClientIdentity",
    "Gate3SelectionReceipt",
    "official_source_locators_digest",
    "supported_versions_observed_digest",
]
