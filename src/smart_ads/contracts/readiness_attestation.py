"""Closed P1 readiness attestation payload, attestation and `readiness_attestation_target` subject (Subprojeto 15, Wave 1C).

ADR-0001 §12.3 (target subject, L2925-2927) and §12.6 (payload / attestation envelopes, L3379-3393).

Pure contract layer: imports only stdlib ``collections.abc``, ``dataclasses``, ``types``, ``typing`` and
``smart_ads.contracts.*``. The attestation is strictly one-way: it references the payload and the single-use
authorization/reservation only, never an execution, consumption, effect-proof, Gate 4 or cutover artifact.

``manifest_digest`` is the manifest's ``integrity.content_digest`` (ADR L3161-3163); it is therefore only
shape-checked here and is deliberately *not* tied to ``manifest_locator.content_digest``.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA, require_sha256
from smart_ads.contracts.effects import (
    _P1EnvelopeBase,
    _reparse_p1,
    _require_locator_digest_pair,
    _strict_id,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.rollback_protocol import _require_exact_str
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    require_exact_keys,
    validate_envelope_timestamp_utc,
)

READINESS_ATTESTATION_PAYLOAD_SCHEMA: Final[str] = "smart_ads/readiness_attestation_payload/v1"
READINESS_ATTESTATION_SCHEMA: Final[str] = "smart_ads/readiness_attestation/v1"
READINESS_ATTESTATION_SCHEMAS: Final[tuple[str, ...]] = (
    READINESS_ATTESTATION_PAYLOAD_SCHEMA, READINESS_ATTESTATION_SCHEMA,
)
READINESS_ATTESTATION_TARGET_KIND: Final[str] = "readiness_attestation_target"
READINESS_ATTESTATION_TARGET_KEYS: Final[frozenset[str]] = frozenset(
    "subject_kind migration_run_context_locator readiness_attestation_payload_locator"
    " readiness_attestation_payload_digest manifest_locator manifest_digest manifest_validation_record_locator"
    " manifest_validation_record_digest resolved_graph_digest tripartite_equality_digest"
    " effect_proof_set_digest".split()
)
_MANIFEST_SCHEMA: Final[str] = "smart_ads/migration_manifest/v1"
_VALIDATION_RECORD_SCHEMA: Final[str] = "smart_ads/manifest_validation_record/v1"
_AUTHORIZATION_SCHEMA: Final[str] = "smart_ads/authorization_receipt/v1"
_RESERVATION_SCHEMA: Final[str] = "smart_ads/authorization_reservation_record/v1"
_PAYLOAD_STATUS: Final[str] = "ready_for_attestation"
_DECISION_READY: Final[str] = "ready"
_BOUND_DIGESTS: Final[tuple[str, ...]] = ("manifest_digest", "resolved_graph_digest", "tripartite_equality_digest", "effect_proof_set_digest")


def _same_locator(left: ArtifactLocator, right: ArtifactLocator) -> bool:
    return canonicalize_jcs(left.to_dict()) == canonicalize_jcs(right.to_dict())


def _check_locators(obj: Any, label: str) -> None:
    for name, expected_type in obj._LOCATOR_FIELDS.items():
        _typed_locator(getattr(obj, name), field_name=f"{label}.{name}", expected_type=expected_type)


def _check_digests(obj: Any, names: tuple[str, ...], label: str) -> None:
    for name in names:
        require_sha256(getattr(obj, name), field_name=f"{label}.{name}")


# --- `readiness_attestation_target` effect subject ----------------------------------------
@dataclass(frozen=True, slots=True)
class ReadinessAttestationTarget(_SubjectBase):
    """Closed ADR §12.3 `readiness_attestation_target` subject (exactly 11 keys)."""
    KEYS: ClassVar[frozenset[str]] = READINESS_ATTESTATION_TARGET_KEYS
    SUBJECT_KIND: ClassVar[str] = READINESS_ATTESTATION_TARGET_KIND
    _LABEL: ClassVar[str] = "readiness_attestation_target"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "readiness_attestation_payload_locator": READINESS_ATTESTATION_PAYLOAD_SCHEMA,
        "manifest_locator": _MANIFEST_SCHEMA,
        "manifest_validation_record_locator": _VALIDATION_RECORD_SCHEMA,
    })
    _DIGEST_PAIRS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("readiness_attestation_payload_locator", "readiness_attestation_payload_digest"),
        ("manifest_validation_record_locator", "manifest_validation_record_digest"),
    )
    subject_kind: str
    migration_run_context_locator: ArtifactLocator
    readiness_attestation_payload_locator: ArtifactLocator
    readiness_attestation_payload_digest: str
    manifest_locator: ArtifactLocator
    manifest_digest: str
    manifest_validation_record_locator: ArtifactLocator
    manifest_validation_record_digest: str
    resolved_graph_digest: str
    tripartite_equality_digest: str
    effect_proof_set_digest: str

    @classmethod
    def from_dict(cls, data: object) -> ReadinessAttestationTarget:
        mapping = require_exact_keys(data, cls.KEYS, label=cls._LABEL)
        kwargs = {
            key: ArtifactLocator.from_dict(mapping[key], expected_type=cls._LOCATOR_FIELDS[key])
            if key in cls._LOCATOR_FIELDS else mapping[key]
            for key in cls.KEYS
        }
        return cls(**kwargs)

    def __post_init__(self) -> None:
        label = self._LABEL
        _require_exact_str(self.subject_kind, expected=self.SUBJECT_KIND, field_name=f"{label}.subject_kind")
        _check_locators(self, label)
        for loc_field, digest_field in self._DIGEST_PAIRS:
            _require_locator_digest_pair(
                getattr(self, loc_field), getattr(self, digest_field),
                expected_type=self._LOCATOR_FIELDS[loc_field],
                loc_field=f"{label}.{loc_field}", digest_field=f"{label}.{digest_field}",
            )
        _check_digests(self, _BOUND_DIGESTS, label)


# --- P1 envelopes -------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ReadinessAttestationPayload(_P1EnvelopeBase):
    """Closed P1 `smart_ads/readiness_attestation_payload/v1` envelope (12 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = READINESS_ATTESTATION_PAYLOAD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema payload_id migration_run_context_locator manifest_locator manifest_digest"
        " manifest_validation_record_locator manifest_validation_record_digest resolved_graph_digest"
        " tripartite_equality_digest effect_proof_set_digest finalized_at_utc payload_status".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "readiness_attestation_payload"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "manifest_locator": _MANIFEST_SCHEMA,
        "manifest_validation_record_locator": _VALIDATION_RECORD_SCHEMA,
    })
    payload_id: str
    migration_run_context_locator: ArtifactLocator
    manifest_locator: ArtifactLocator
    manifest_digest: str
    manifest_validation_record_locator: ArtifactLocator
    manifest_validation_record_digest: str
    resolved_graph_digest: str
    tripartite_equality_digest: str
    effect_proof_set_digest: str
    finalized_at_utc: str
    payload_status: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.payload_id, field_name=f"{label}.payload_id")
        _check_locators(self, label)
        _require_locator_digest_pair(
            self.manifest_validation_record_locator, self.manifest_validation_record_digest,
            expected_type=_VALIDATION_RECORD_SCHEMA,
            loc_field=f"{label}.manifest_validation_record_locator",
            digest_field=f"{label}.manifest_validation_record_digest",
        )
        _check_digests(self, _BOUND_DIGESTS, label)
        validate_envelope_timestamp_utc(self.finalized_at_utc, field_name=f"{label}.finalized_at_utc")
        _require_exact_str(self.payload_status, expected=_PAYLOAD_STATUS, field_name=f"{label}.payload_status")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


@dataclass(frozen=True, slots=True)
class ReadinessAttestation(_P1EnvelopeBase):
    """Closed P1 `smart_ads/readiness_attestation/v1` envelope (7 core keys + `integrity`); no forward edges."""
    SCHEMA: ClassVar[str] = READINESS_ATTESTATION_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema payload_locator payload_digest authorization_locator reservation_locator attested_at_utc"
        " decision".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "readiness_attestation"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "payload_locator": READINESS_ATTESTATION_PAYLOAD_SCHEMA,
        "authorization_locator": _AUTHORIZATION_SCHEMA,
        "reservation_locator": _RESERVATION_SCHEMA,
    })
    payload_locator: ArtifactLocator
    payload_digest: str
    authorization_locator: ArtifactLocator
    reservation_locator: ArtifactLocator
    attested_at_utc: str
    decision: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _check_locators(self, label)
        _require_locator_digest_pair(
            self.payload_locator, self.payload_digest, expected_type=READINESS_ATTESTATION_PAYLOAD_SCHEMA,
            loc_field=f"{label}.payload_locator", digest_field=f"{label}.payload_digest",
        )
        validate_envelope_timestamp_utc(self.attested_at_utc, field_name=f"{label}.attested_at_utc")
        _require_exact_str(self.decision, expected=_DECISION_READY, field_name=f"{label}.decision")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


# --- public subject validator -------------------------------------------------------------
def _coerce_subject(subject: object) -> ReadinessAttestationTarget:
    """Typed targets are re-validated from their `to_dict()`; mappings are parsed."""
    if type(subject) is ReadinessAttestationTarget:
        return ReadinessAttestationTarget.from_dict(subject.to_dict())
    if isinstance(subject, Mapping):
        return ReadinessAttestationTarget.from_dict(subject)
    raise ClosedValidationError(
        f"readiness_attestation_target: expected mapping or ReadinessAttestationTarget, got {type(subject).__name__}"
    )


def _coerce_attestation(attestation: object) -> ReadinessAttestation:
    if isinstance(attestation, Mapping):
        return ReadinessAttestation.from_dict(attestation)
    return _reparse_p1(attestation, ReadinessAttestation, label="readiness_attestation")


def validate_readiness_attestation_subject(
    subject: Mapping[str, Any] | ReadinessAttestationTarget,
    attestation: ReadinessAttestation | Mapping[str, Any] | None = None,
) -> None:
    """Enforce the closed ADR §12.3 subject (11 keys) and, when given, its parity with the attestation payload binding."""
    target = _coerce_subject(subject)
    if attestation is None:
        return
    checked = _coerce_attestation(attestation)
    label = "readiness_attestation_target"
    if not _same_locator(checked.payload_locator, target.readiness_attestation_payload_locator):
        raise ClosedValidationError(f"{label}.readiness_attestation_payload_locator: does not match attestation.payload_locator")
    if checked.payload_digest != target.readiness_attestation_payload_digest:
        raise ClosedValidationError(f"{label}.readiness_attestation_payload_digest: does not match attestation.payload_digest")


__all__ = [
    "READINESS_ATTESTATION_PAYLOAD_SCHEMA", "READINESS_ATTESTATION_SCHEMA", "READINESS_ATTESTATION_SCHEMAS",
    "READINESS_ATTESTATION_TARGET_KEYS", "READINESS_ATTESTATION_TARGET_KIND", "ReadinessAttestation",
    "ReadinessAttestationPayload", "ReadinessAttestationTarget", "validate_readiness_attestation_subject",
]
