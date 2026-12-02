"""Closed P1 migration manifest and manifest validation record contracts (Subprojeto 15, Wave 1B).

Pure contract layer (ADR-0001 §12.5): imports only stdlib ``__future__``, ``collections.abc``, ``dataclasses``,
``types``, ``typing`` and ``smart_ads.contracts.*``.

Canonical identity rule (ADR-0001 L3161–3163): the manifest identity carried as ``manifest_digest`` by every
downstream record is ``manifest.integrity.content_digest`` — never ``manifest.locator().content_digest`` — so
`ManifestValidationRecord` only checks its ``sha256:`` shape here; the cross-record binding is verified by the
application layer that holds the resolved manifest envelope.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA, require_sha256
from smart_ads.contracts.consumer import _CLOCK_ATTESTATION_SCHEMA, TripartiteTarget
from smart_ads.contracts.effects import (
    EffectProof,
    _P1EnvelopeBase,
    _require_json_list,
    _require_locator_digest_pair,
    _safe_int,
    _sorted_locator_tuple,
    _split_p1_envelope,
    _strict_str,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs, jcs_sha256
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, validate_envelope_timestamp_utc
from smart_ads.contracts.shadow_calendar import LIVE_CERTIFICATION_HEAD_SCHEMA

MIGRATION_MANIFEST_SCHEMA: Final[str] = "smart_ads/migration_manifest/v1"
MANIFEST_VALIDATION_RECORD_SCHEMA: Final[str] = "smart_ads/manifest_validation_record/v1"
MANIFEST_SCHEMAS: Final[tuple[str, ...]] = (MIGRATION_MANIFEST_SCHEMA, MANIFEST_VALIDATION_RECORD_SCHEMA)
LIVE_CERTIFICATION_TRANSITION_SCHEMA: Final[str] = "smart_ads/live_certification_transition/v1"
_EFFECT_PROOF_SCHEMA: Final[str] = EffectProof.SCHEMA
_VALIDATION_STATUS: Final[str] = "PASS"

MANIFEST_PREREQUISITE_SLOTS: Final[tuple[tuple[str, str], ...]] = (
    ("decomposition_manifest", "smart_ads/decomposition_manifest/v1"),
    ("delivery_mode_decision", "smart_ads/delivery_mode_decision_receipt/v1"),
    ("legacy_live_read_activation", "smart_ads/smart_ads_live_read_activation_receipt/v1"),
    ("gov1_convergence", "smart_ads/gov1_convergence_record/v1"),
    ("certification_7a", "smart_ads/certification_7a_record/v1"),
    ("gate3_selection", "smart_ads/gate3_selection_receipt/v1"),
    ("workload_identity_effect_proof", _EFFECT_PROOF_SCHEMA),
    ("deployment_config_effect_proof", _EFFECT_PROOF_SCHEMA),
    ("candidate_live_call_7b_effect_proof", _EFFECT_PROOF_SCHEMA),
    ("reference_live_call_7b_effect_proof", _EFFECT_PROOF_SCHEMA),
    ("certification_7b", "smart_ads/certification_7b_record/v1"),
    ("live_certification_transition", LIVE_CERTIFICATION_TRANSITION_SCHEMA),
    ("live_certification_certificate", "smart_ads/live_certification_certificate/v1"),
    ("seam_parity", "smart_ads/seam_parity_record/v1"),
    ("shadow_mode_effect_proof", _EFFECT_PROOF_SCHEMA),
    ("shadow_acceptance", "smart_ads/shadow_acceptance_record/v1"),
    ("operational_read_proof_set", "smart_ads/operational_read_proof_set/v1"),
    ("rollback_test_effect_proof", _EFFECT_PROOF_SCHEMA),
    ("rollback_test_receipt", "smart_ads/rollback_test_receipt/v1"),
)
_SLOT_TYPES: Final[Mapping[str, str]] = MappingProxyType(dict(MANIFEST_PREREQUISITE_SLOTS))
_SLOT_NAMES: Final[tuple[str, ...]] = tuple(name for name, _ in MANIFEST_PREREQUISITE_SLOTS)

_RECORD_DIGEST_FIELDS: Final[tuple[str, ...]] = (
    "manifest_digest",
    "validator_binary_digest",
    "validator_build_digest",
    "validator_source_digest",
    "schema_bundle_digest",
    "profile_inventory_digest",
    "tripartite_equality_digest",
    "effect_proof_set_digest",
    "rollback_receipt_digest",
)


# --- digest helpers -----------------------------------------------------------------------
def compute_resolved_graph_digest(locators: object) -> str:
    """``jcs_sha256`` of the JCS array of a non-empty, strictly ascending (by JCS bytes), unique locator list/tuple."""
    checked = _sorted_locator_tuple(locators, field_name="resolved_locator_set")
    return jcs_sha256([loc.to_dict() for loc in checked])


def compute_effect_proof_set_digest(effect_locators: object) -> str:
    """``jcs_sha256`` of the deduplicated, JCS-byte-sorted JCS array of ``effect_proof/v1`` locators (non-empty)."""
    field = "effect_proof_locators"
    if isinstance(effect_locators, (str, bytes, Mapping)) or not isinstance(effect_locators, Iterable):
        raise ClosedValidationError(f"{field}: expected iterable of ArtifactLocator")
    keyed: dict[bytes, ArtifactLocator] = {}
    for idx, item in enumerate(effect_locators):
        loc = _typed_locator(item, field_name=f"{field}[{idx}]", expected_type=_EFFECT_PROOF_SCHEMA)
        keyed.setdefault(canonicalize_jcs(loc.to_dict()), loc)
    if not keyed:
        raise ClosedValidationError(f"{field}: collection must not be empty")
    return jcs_sha256([keyed[key].to_dict() for key in sorted(keyed)])


# --- shared field checks ------------------------------------------------------------------
def _require_slot_name(value: object, *, field_name: str) -> str:
    name = _strict_str(value, field_name=field_name)
    if name not in _SLOT_TYPES:
        raise ClosedValidationError(f"{field_name}: unknown manifest prerequisite slot {name!r}")
    return name


def _require_tripartite(value: object, *, field_name: str) -> TripartiteTarget:
    if type(value) is not TripartiteTarget:
        raise ClosedValidationError(f"{field_name}: expected TripartiteTarget, got {type(value).__name__}")
    try:
        raw = value.to_dict()
    except Exception as exc:
        raise ClosedValidationError(f"{field_name}: corrupted TripartiteTarget: {exc}") from None
    return TripartiteTarget.from_dict(raw)


def _require_slot_tuple(values: object, *, field_name: str) -> tuple[ManifestPrerequisiteSlot, ...]:
    if not isinstance(values, (list, tuple)):
        raise ClosedValidationError(f"{field_name}: expected list or tuple of ManifestPrerequisiteSlot")
    if len(values) != len(MANIFEST_PREREQUISITE_SLOTS):
        raise ClosedValidationError(f"{field_name}: expected exactly {len(MANIFEST_PREREQUISITE_SLOTS)} slots, got {len(values)}")
    checked: list[ManifestPrerequisiteSlot] = []
    for idx, (item, expected_name) in enumerate(zip(values, _SLOT_NAMES, strict=True)):
        if type(item) is not ManifestPrerequisiteSlot:
            raise ClosedValidationError(f"{field_name}[{idx}]: expected ManifestPrerequisiteSlot, got {type(item).__name__}")
        fresh = ManifestPrerequisiteSlot.from_dict(item.to_dict())
        if fresh.slot != expected_name:
            raise ClosedValidationError(f"{field_name}[{idx}]: expected slot {expected_name!r}, got {fresh.slot!r} (canonical order)")
        checked.append(fresh)
    return tuple(checked)


@dataclass(frozen=True, slots=True)
class ManifestPrerequisiteSlot(_SubjectBase):
    """Closed 2-member ``{slot, locator}`` manifest prerequisite binding (ADR-0001 §12.5)."""

    KEYS: ClassVar[frozenset[str]] = frozenset({"slot", "locator"})
    slot: str
    locator: ArtifactLocator

    def __post_init__(self) -> None:
        label = "manifest_prerequisite_slot"
        name = _require_slot_name(self.slot, field_name=f"{label}.slot")
        _typed_locator(self.locator, field_name=f"{label}.locator", expected_type=_SLOT_TYPES[name])

    @classmethod
    def from_dict(cls, data: object) -> ManifestPrerequisiteSlot:
        label = "manifest_prerequisite_slot"
        m = require_exact_keys(data, cls.KEYS, label=label)
        name = _require_slot_name(m["slot"], field_name=f"{label}.slot")
        return cls(slot=name, locator=ArtifactLocator.from_dict(m["locator"], expected_type=_SLOT_TYPES[name]))


@dataclass(frozen=True, slots=True)
class MigrationManifest(_P1EnvelopeBase):
    """Closed P1 ``smart_ads/migration_manifest/v1`` envelope (ADR-0001 §12.5 L3112–3163)."""

    SCHEMA: ClassVar[str] = MIGRATION_MANIFEST_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[MIGRATION_MANIFEST_SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset({
        "$schema", "migration_run_context_locator", "generated_at_utc", "live_certification_head_locator",
        "tripartite_target", "prerequisite_locators",
    })
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "migration_manifest"
    migration_run_context_locator: ArtifactLocator
    generated_at_utc: str
    live_certification_head_locator: ArtifactLocator
    tripartite_target: TripartiteTarget
    prerequisite_locators: tuple[ManifestPrerequisiteSlot, ...]
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=RUN_CONTEXT_SCHEMA)
        validate_envelope_timestamp_utc(self.generated_at_utc, field_name=f"{label}.generated_at_utc")
        _typed_locator(self.live_certification_head_locator, field_name=f"{label}.live_certification_head_locator", expected_type=LIVE_CERTIFICATION_HEAD_SCHEMA)
        object.__setattr__(self, "tripartite_target", _require_tripartite(self.tripartite_target, field_name=f"{label}.tripartite_target"))
        object.__setattr__(self, "prerequisite_locators", _require_slot_tuple(self.prerequisite_locators, field_name=f"{label}.prerequisite_locators"))
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> MigrationManifest:
        label = cls._LABEL
        m, integrity = _split_p1_envelope(data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=label, require_signed=require_signed)
        raw_slots = _require_json_list(m, "prerequisite_locators", label=label)
        return cls(
            migration_run_context_locator=ArtifactLocator.from_dict(m["migration_run_context_locator"], expected_type=RUN_CONTEXT_SCHEMA),
            generated_at_utc=m["generated_at_utc"],
            live_certification_head_locator=ArtifactLocator.from_dict(m["live_certification_head_locator"], expected_type=LIVE_CERTIFICATION_HEAD_SCHEMA),
            tripartite_target=TripartiteTarget.from_dict(m["tripartite_target"]),
            prerequisite_locators=tuple(ManifestPrerequisiteSlot.from_dict(raw) for raw in raw_slots),
            integrity=integrity,
        )

    def slot_locator(self, slot_name: str) -> ArtifactLocator:
        """Return the locator bound to ``slot_name`` (fails closed on unknown slot names)."""
        name = _require_slot_name(slot_name, field_name=f"{self._LABEL}.slot_name")
        return self.prerequisite_locators[_SLOT_NAMES.index(name)].locator


_RECORD_LOCATOR_TYPES: Final[Mapping[str, str]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "manifest_locator": MIGRATION_MANIFEST_SCHEMA,
    "observed_live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
    "clock_attestation_locator": _CLOCK_ATTESTATION_SCHEMA,
})


def _check_record_fields(rec: ManifestValidationRecord, *, label: str) -> None:
    for attr, expected_type in _RECORD_LOCATOR_TYPES.items():
        _typed_locator(getattr(rec, attr), field_name=f"{label}.{attr}", expected_type=expected_type)
    for attr in _RECORD_DIGEST_FIELDS:
        require_sha256(getattr(rec, attr), field_name=f"{label}.{attr}")
    _safe_int(rec.observed_live_certification_head_epoch, field_name=f"{label}.observed_live_certification_head_epoch", minimum=1)
    _require_locator_digest_pair(
        rec.observed_live_certification_head_locator, rec.observed_live_certification_head_digest,
        expected_type=LIVE_CERTIFICATION_HEAD_SCHEMA,
        loc_field=f"{label}.observed_live_certification_head_locator",
        digest_field=f"{label}.observed_live_certification_head_digest",
    )
    validate_envelope_timestamp_utc(rec.validated_at_utc, field_name=f"{label}.validated_at_utc")
    if _strict_str(rec.validation_status, field_name=f"{label}.validation_status") != _VALIDATION_STATUS:
        raise ClosedValidationError(f"{label}.validation_status: must equal {_VALIDATION_STATUS!r}")


@dataclass(frozen=True, slots=True)
class ManifestValidationRecord(_P1EnvelopeBase):
    """Closed P1 ``smart_ads/manifest_validation_record/v1`` envelope (ADR-0001 §12.5)."""

    SCHEMA: ClassVar[str] = MANIFEST_VALIDATION_RECORD_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[MANIFEST_VALIDATION_RECORD_SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset({
        "$schema", "migration_run_context_locator", "manifest_locator", "manifest_digest",
        "observed_live_certification_head_locator", "observed_live_certification_head_epoch",
        "observed_live_certification_head_digest", "validator_binary_digest", "validator_build_digest",
        "validator_source_digest", "schema_bundle_digest", "profile_inventory_digest", "clock_attestation_locator",
        "validated_at_utc", "resolved_locator_set", "resolved_graph_digest", "tripartite_equality_digest",
        "effect_proof_set_digest", "rollback_receipt_digest", "validation_status",
    })
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "manifest_validation_record"
    migration_run_context_locator: ArtifactLocator
    manifest_locator: ArtifactLocator
    manifest_digest: str
    observed_live_certification_head_locator: ArtifactLocator
    observed_live_certification_head_epoch: int
    observed_live_certification_head_digest: str
    validator_binary_digest: str
    validator_build_digest: str
    validator_source_digest: str
    schema_bundle_digest: str
    profile_inventory_digest: str
    clock_attestation_locator: ArtifactLocator
    validated_at_utc: str
    resolved_locator_set: tuple[ArtifactLocator, ...]
    resolved_graph_digest: str
    tripartite_equality_digest: str
    effect_proof_set_digest: str
    rollback_receipt_digest: str
    validation_status: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _check_record_fields(self, label=label)
        resolved = _sorted_locator_tuple(self.resolved_locator_set, field_name=f"{label}.resolved_locator_set")
        object.__setattr__(self, "resolved_locator_set", resolved)
        graph = require_sha256(self.resolved_graph_digest, field_name=f"{label}.resolved_graph_digest")
        if graph != compute_resolved_graph_digest(resolved):
            raise ClosedValidationError(f"{label}.resolved_graph_digest: must equal compute_resolved_graph_digest(resolved_locator_set)")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> ManifestValidationRecord:
        label = cls._LABEL
        m, integrity = _split_p1_envelope(data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=label, require_signed=require_signed)
        raw_resolved = _require_json_list(m, "resolved_locator_set", label=label)
        kwargs: dict[str, Any] = {
            key: m[key] for key in cls.CORE_KEYS
            if key not in {"$schema", "resolved_locator_set"} and key not in _RECORD_LOCATOR_TYPES
        }
        for key, expected_type in _RECORD_LOCATOR_TYPES.items():
            kwargs[key] = ArtifactLocator.from_dict(m[key], expected_type=expected_type)
        kwargs["resolved_locator_set"] = tuple(ArtifactLocator.from_dict(raw) for raw in raw_resolved)
        return cls(**kwargs, integrity=integrity)


__all__ = [
    "LIVE_CERTIFICATION_HEAD_SCHEMA",
    "LIVE_CERTIFICATION_TRANSITION_SCHEMA",
    "MANIFEST_PREREQUISITE_SLOTS",
    "MANIFEST_SCHEMAS",
    "MANIFEST_VALIDATION_RECORD_SCHEMA",
    "MIGRATION_MANIFEST_SCHEMA",
    "ManifestPrerequisiteSlot",
    "ManifestValidationRecord",
    "MigrationManifest",
    "compute_effect_proof_set_digest",
    "compute_resolved_graph_digest",
]
