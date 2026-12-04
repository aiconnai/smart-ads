"""Closed post-cutover incident rollback target, result, and receipt contracts (S16 Wave 1B; ADR-0001 §§11.3, 12.3, 12.7)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final, TypeVar

from smart_ads.contracts.activation_reconciliation import RUN_CONTEXT_SCHEMA, require_literal_true, require_sha256
from smart_ads.contracts.effects import (
    EffectProof,
    _reparse_p1,
    _require_locator_digest_pair,
    _safe_int,
    _sorted_locator_tuple,
    _split_p1_envelope,
    _strict_id,
    _strict_str,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.gate4_cutover import (
    CUTOVER_EXECUTION_RESULT_SCHEMA,
    CUTOVER_ROUTING_TARGET,
    _Gate4EnvelopeBase,
    _subject_locator,
    _utc6_micros,
    _validate_consumer,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity, canonicalize_jcs
from smart_ads.contracts.rollback_execution import ROLLBACK_QUERY_LOG_SCHEMA, _require_same_identity
from smart_ads.contracts.rollback_protocol import (
    CLOCK_ATTESTATION_SCHEMA,
    CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
    CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    FEATURE_FLAG_ACK_RECORD_SCHEMA,
    FEATURE_FLAG_READBACK_RECORD_SCHEMA,
    IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
    MAX_TRANSITION_DURATION_MS,
    ROLLBACK_DRAIN_RECORD_SCHEMA,
    ROLLBACK_PRESTATE_RECORD_SCHEMA,
    ROLLBACK_TOGGLE_EVENT_SCHEMA,
    _require_exact_int,
    _require_exact_str,
    require_literal_false,
    utc_iso_to_epoch_ms,
)
from smart_ads.contracts.scalars import ClosedValidationError, require_exact_keys, require_mapping
from smart_ads.contracts.shadow_proof_set import _parse_locator
from smart_ads.contracts.stabilization import STABILIZATION_HOUR_BUCKET_SCHEMA

_E = TypeVar("_E", bound="_IncidentRollbackEnvelopeBase")

INCIDENT_ROLLBACK_RESULT_SCHEMA: Final[str] = "smart_ads/incident_rollback_result/v1"
INCIDENT_ROLLBACK_RECEIPT_SCHEMA: Final[str] = "smart_ads/incident_rollback_receipt/v1"
INCIDENT_ROLLBACK_SCHEMAS: Final[tuple[str, ...]] = (INCIDENT_ROLLBACK_RESULT_SCHEMA, INCIDENT_ROLLBACK_RECEIPT_SCHEMA)
INCIDENT_ROLLBACK_TARGET_KIND: Final[str] = "incident_rollback_target"
INCIDENT_ROLLBACK_ACTION: Final[str] = "incident_rollback"
INCIDENT_ROLLBACK_DAG_SLOT: Final[str] = "incident_rollback_effect_proof"
_CAPABILITY_INVALIDATION_SCHEMA: Final[str] = "smart_ads/capability_invalidation_transition/v1"
DISQUALIFYING_EVIDENCE_SCHEMAS: Final[frozenset[str]] = frozenset({
    STABILIZATION_HOUR_BUCKET_SCHEMA,
    _CAPABILITY_INVALIDATION_SCHEMA,
})

INCIDENT_ROLLBACK_TARGET_KEYS: Final[frozenset[str]] = frozenset(
    "subject_kind migration_run_context_locator cutover_effect_proof_locator cutover_execution_result_locator"
    " cutover_execution_result_digest tripartite_cutover_digest effective_cutover_at_utc"
    " disqualifying_evidence_locators rollback_prestate_locator consumer_repository consumer_commit_sha"
    " consumer_deployment_readback_locator consumer_deployment_readback_digest"
    " consumer_feature_flag_contract_locator ibvi_ads_delegation_contract_locator flag_key routing_target"
    " write_plane_and_ibvi_ads_preserved".split()
)

_COMMON_LOCATOR_TYPES: Final[Mapping[str, str]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "cutover_effect_proof_locator": EffectProof.SCHEMA,
    "cutover_execution_result_locator": CUTOVER_EXECUTION_RESULT_SCHEMA,
    "rollback_prestate_locator": ROLLBACK_PRESTATE_RECORD_SCHEMA,
    "consumer_feature_flag_contract_locator": CONSUMER_FEATURE_FLAG_CONTRACT_SCHEMA,
    "ibvi_ads_delegation_contract_locator": IBVI_ADS_DELEGATION_CONTRACT_SCHEMA,
})
_TARGET_LOCATOR_TYPES: Final[Mapping[str, str]] = MappingProxyType({
    **_COMMON_LOCATOR_TYPES,
    "consumer_deployment_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
})
_SUBJECT_RESULT_PARITY: Final[tuple[str, ...]] = (
    "migration_run_context_locator", "cutover_effect_proof_locator", "cutover_execution_result_locator",
    "cutover_execution_result_digest", "tripartite_cutover_digest", "effective_cutover_at_utc",
    "disqualifying_evidence_locators", "rollback_prestate_locator", "consumer_repository", "consumer_commit_sha",
    "consumer_deployment_readback_locator", "consumer_deployment_readback_digest",
    "consumer_feature_flag_contract_locator", "ibvi_ads_delegation_contract_locator", "flag_key",
    "routing_target", "write_plane_and_ibvi_ads_preserved",
)


def _validate_disqualifying(raw: object, *, label: str) -> tuple[ArtifactLocator, ...]:
    locs = _sorted_locator_tuple(raw, field_name=f"{label}.disqualifying_evidence_locators", expected_type=None, allow_empty=False)
    for idx, loc in enumerate(locs):
        if loc.artifact_type not in DISQUALIFYING_EVIDENCE_SCHEMAS:
            raise ClosedValidationError(
                f"{label}.disqualifying_evidence_locators[{idx}]: unsupported evidence schema {loc.artifact_type!r}"
            )
    return locs


def _validate_cutover_ref(cutover_loc: object, cutover_digest: object, tri_digest: object, cutover_ts: object, *, label: str) -> int:
    _require_locator_digest_pair(
        cutover_loc, cutover_digest, expected_type=CUTOVER_EXECUTION_RESULT_SCHEMA,
        loc_field=f"{label}.cutover_execution_result_locator", digest_field=f"{label}.cutover_execution_result_digest",
    )
    require_sha256(tri_digest, field_name=f"{label}.tripartite_cutover_digest")
    return _utc6_micros(cutover_ts, field_name=f"{label}.effective_cutover_at_utc")


def _validate_transition_times(cutover_us: int, transition_ts: object, completed_ts: object, *, label: str) -> None:
    trans_us = utc_iso_to_epoch_ms(transition_ts, field_name=f"{label}.effective_legacy_path_transition_at_utc") * 1000
    comp_us = utc_iso_to_epoch_ms(completed_ts, field_name=f"{label}.completed_at_utc") * 1000
    if trans_us <= cutover_us:
        raise ClosedValidationError(f"{label}.effective_legacy_path_transition_at_utc: must follow effective_cutover_at_utc")
    if comp_us < trans_us:
        raise ClosedValidationError(f"{label}.completed_at_utc: must not precede effective_legacy_path_transition_at_utc")


class _IncidentRollbackEnvelopeBase(_Gate4EnvelopeBase):
    """Adds closed disqualifying-evidence locator list parsing over `_Gate4EnvelopeBase`."""
    __slots__ = ()

    @classmethod
    def from_dict(cls: type[_E], data: object, *, require_signed: bool = False) -> _E:
        lbl = cls._LABEL
        m, integrity = _split_p1_envelope(data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=lbl, require_signed=require_signed)
        kw: dict[str, Any] = {}
        for key in sorted(cls.CORE_KEYS - {"$schema"}):
            fn = f"{lbl}.{key}"
            if key in cls._LOCATOR_FIELDS:
                kw[key] = _parse_locator(m[key], field_name=fn, expected_type=cls._LOCATOR_FIELDS[key])
            elif key == "disqualifying_evidence_locators":
                if type(m[key]) is not list:
                    raise ClosedValidationError(f"{fn}: expected JSON array")
                kw[key] = tuple(_parse_locator(item, field_name=f"{fn}[{i}]", expected_type=None) for i, item in enumerate(m[key]))
            else:
                kw[key] = m[key]
        return cls(**kw, integrity=integrity)


@dataclass(frozen=True, slots=True)
class IncidentRollbackTarget(_SubjectBase):
    """Closed ADR §12.3 ``incident_rollback_target`` effect subject (18 keys)."""
    KEYS: ClassVar[frozenset[str]] = INCIDENT_ROLLBACK_TARGET_KEYS
    _LABEL: ClassVar[str] = "incident_rollback_target"
    subject_kind: str
    migration_run_context_locator: ArtifactLocator
    cutover_effect_proof_locator: ArtifactLocator
    cutover_execution_result_locator: ArtifactLocator
    cutover_execution_result_digest: str
    tripartite_cutover_digest: str
    effective_cutover_at_utc: str
    disqualifying_evidence_locators: tuple[ArtifactLocator, ...]
    rollback_prestate_locator: ArtifactLocator
    consumer_repository: str
    consumer_commit_sha: str
    consumer_deployment_readback_locator: ArtifactLocator
    consumer_deployment_readback_digest: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    flag_key: str
    routing_target: str
    write_plane_and_ibvi_ads_preserved: bool

    @classmethod
    def from_dict(cls, data: object, *, label: str | None = None) -> IncidentRollbackTarget:
        lbl = label or cls._LABEL
        m = require_exact_keys(require_mapping(data, label=lbl), cls.KEYS, label=lbl)
        kw: dict[str, Any] = dict(m)
        for name, expected_type in _TARGET_LOCATOR_TYPES.items():
            kw[name] = _subject_locator(m[name], field_name=f"{lbl}.{name}", expected_type=expected_type)
        raw_disq = m["disqualifying_evidence_locators"]
        if type(raw_disq) is not list:
            raise ClosedValidationError(f"{lbl}.disqualifying_evidence_locators: expected JSON array")
        kw["disqualifying_evidence_locators"] = tuple(
            _subject_locator(item, field_name=f"{lbl}.disqualifying_evidence_locators[{i}]", expected_type=item.get("artifact_type") if isinstance(item, Mapping) else "")
            if isinstance(item, ArtifactLocator) else _parse_locator(item, field_name=f"{lbl}.disqualifying_evidence_locators[{i}]", expected_type=None)
            for i, item in enumerate(raw_disq)
        )
        return cls(**kw)

    def __post_init__(self) -> None:
        lbl = self._LABEL
        _require_exact_str(self.subject_kind, expected=INCIDENT_ROLLBACK_TARGET_KIND, field_name=f"{lbl}.subject_kind")
        for name, expected_type in _TARGET_LOCATOR_TYPES.items():
            _typed_locator(getattr(self, name), field_name=f"{lbl}.{name}", expected_type=expected_type)
        _validate_cutover_ref(self.cutover_execution_result_locator, self.cutover_execution_result_digest,
                              self.tripartite_cutover_digest, self.effective_cutover_at_utc, label=lbl)
        object.__setattr__(self, "disqualifying_evidence_locators", _validate_disqualifying(self.disqualifying_evidence_locators, label=lbl))
        _require_locator_digest_pair(
            self.consumer_deployment_readback_locator, self.consumer_deployment_readback_digest,
            expected_type=CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
            loc_field=f"{lbl}.consumer_deployment_readback_locator", digest_field=f"{lbl}.consumer_deployment_readback_digest",
        )
        _validate_consumer(self.consumer_repository, self.consumer_commit_sha, self.routing_target, label=lbl)
        _strict_id(self.flag_key, field_name=f"{lbl}.flag_key")
        require_literal_true(self.write_plane_and_ibvi_ads_preserved, field_name=f"{lbl}.write_plane_and_ibvi_ads_preserved")


@dataclass(frozen=True, slots=True)
class IncidentRollbackResult(_IncidentRollbackEnvelopeBase):
    """Closed P1 ``smart_ads/incident_rollback_result/v1`` (27 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = INCIDENT_ROLLBACK_RESULT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema incident_rollback_result_id migration_run_context_locator cutover_effect_proof_locator"
        " cutover_execution_result_locator cutover_execution_result_digest tripartite_cutover_digest"
        " effective_cutover_at_utc disqualifying_evidence_locators rollback_prestate_locator toggle_event_locator"
        " feature_flag_ack_locator rollback_drain_locator feature_flag_readback_locator consumer_repository"
        " consumer_commit_sha consumer_deployment_readback_locator consumer_deployment_readback_digest"
        " consumer_feature_flag_contract_locator ibvi_ads_delegation_contract_locator flag_key routing_target"
        " final_flag_enabled write_plane_and_ibvi_ads_preserved effective_legacy_path_transition_at_utc"
        " completed_at_utc clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "incident_rollback_result"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        **_TARGET_LOCATOR_TYPES,
        "toggle_event_locator": ROLLBACK_TOGGLE_EVENT_SCHEMA,
        "feature_flag_ack_locator": FEATURE_FLAG_ACK_RECORD_SCHEMA,
        "rollback_drain_locator": ROLLBACK_DRAIN_RECORD_SCHEMA,
        "feature_flag_readback_locator": FEATURE_FLAG_READBACK_RECORD_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })

    incident_rollback_result_id: str
    migration_run_context_locator: ArtifactLocator
    cutover_effect_proof_locator: ArtifactLocator
    cutover_execution_result_locator: ArtifactLocator
    cutover_execution_result_digest: str
    tripartite_cutover_digest: str
    effective_cutover_at_utc: str
    disqualifying_evidence_locators: tuple[ArtifactLocator, ...]
    rollback_prestate_locator: ArtifactLocator
    toggle_event_locator: ArtifactLocator
    feature_flag_ack_locator: ArtifactLocator
    rollback_drain_locator: ArtifactLocator
    feature_flag_readback_locator: ArtifactLocator
    consumer_repository: str
    consumer_commit_sha: str
    consumer_deployment_readback_locator: ArtifactLocator
    consumer_deployment_readback_digest: str
    consumer_feature_flag_contract_locator: ArtifactLocator
    ibvi_ads_delegation_contract_locator: ArtifactLocator
    flag_key: str
    routing_target: str
    final_flag_enabled: bool
    write_plane_and_ibvi_ads_preserved: bool
    effective_legacy_path_transition_at_utc: str
    completed_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        for attr in ("incident_rollback_result_id", "flag_key"):
            _strict_id(getattr(self, attr), field_name=f"{lbl}.{attr}")
        cutover_us = _validate_cutover_ref(
            self.cutover_execution_result_locator, self.cutover_execution_result_digest,
            self.tripartite_cutover_digest, self.effective_cutover_at_utc, label=lbl,
        )
        object.__setattr__(self, "disqualifying_evidence_locators", _validate_disqualifying(self.disqualifying_evidence_locators, label=lbl))
        _require_locator_digest_pair(
            self.consumer_deployment_readback_locator, self.consumer_deployment_readback_digest,
            expected_type=CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
            loc_field=f"{lbl}.consumer_deployment_readback_locator", digest_field=f"{lbl}.consumer_deployment_readback_digest",
        )
        _validate_consumer(self.consumer_repository, self.consumer_commit_sha, self.routing_target, label=lbl)
        require_literal_false(self.final_flag_enabled, field_name=f"{lbl}.final_flag_enabled")
        require_literal_true(self.write_plane_and_ibvi_ads_preserved, field_name=f"{lbl}.write_plane_and_ibvi_ads_preserved")
        _validate_transition_times(cutover_us, self.effective_legacy_path_transition_at_utc, self.completed_at_utc, label=lbl)
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)


@dataclass(frozen=True, slots=True)
class IncidentRollbackReceipt(_IncidentRollbackEnvelopeBase):
    """Closed P1 ``smart_ads/incident_rollback_receipt/v1`` (37 core keys + `integrity`)."""
    SCHEMA: ClassVar[str] = INCIDENT_ROLLBACK_RECEIPT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema incident_rollback_receipt_id migration_run_context_locator cutover_effect_proof_locator"
        " cutover_execution_result_locator cutover_execution_result_digest tripartite_cutover_digest"
        " effective_cutover_at_utc disqualifying_evidence_locators rollback_prestate_locator"
        " rollback_toggle_event_locator feature_flag_ack_locator rollback_drain_locator feature_flag_readback_locator"
        " rollback_query_log_locator incident_rollback_result_locator incident_rollback_effect_proof_locator"
        " final_legacy_readback_locator final_legacy_readback_digest gateway_id_set_digest"
        " transition_probe_id_set_digest legacy_id_set_digest injected_id_set_digest completed_id_set_digest"
        " gateway_success_count legacy_success_count transition_probe_count transition_duration_ms"
        " final_flag_enabled write_plane_and_ibvi_ads_preserved missing_count duplicate_count"
        " disallowed_route_count error_count effective_legacy_path_transition_at_utc completed_at_utc"
        " clock_attestation_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "incident_rollback_receipt"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "cutover_effect_proof_locator": EffectProof.SCHEMA,
        "cutover_execution_result_locator": CUTOVER_EXECUTION_RESULT_SCHEMA,
        "rollback_prestate_locator": ROLLBACK_PRESTATE_RECORD_SCHEMA,
        "rollback_toggle_event_locator": ROLLBACK_TOGGLE_EVENT_SCHEMA,
        "feature_flag_ack_locator": FEATURE_FLAG_ACK_RECORD_SCHEMA,
        "rollback_drain_locator": ROLLBACK_DRAIN_RECORD_SCHEMA,
        "feature_flag_readback_locator": FEATURE_FLAG_READBACK_RECORD_SCHEMA,
        "rollback_query_log_locator": ROLLBACK_QUERY_LOG_SCHEMA,
        "incident_rollback_result_locator": INCIDENT_ROLLBACK_RESULT_SCHEMA,
        "incident_rollback_effect_proof_locator": EffectProof.SCHEMA,
        "final_legacy_readback_locator": CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
        "clock_attestation_locator": CLOCK_ATTESTATION_SCHEMA,
    })
    _DIGEST_FIELDS: ClassVar[tuple[str, ...]] = (
        "gateway_id_set_digest", "transition_probe_id_set_digest", "legacy_id_set_digest",
        "injected_id_set_digest", "completed_id_set_digest",
    )

    incident_rollback_receipt_id: str
    migration_run_context_locator: ArtifactLocator
    cutover_effect_proof_locator: ArtifactLocator
    cutover_execution_result_locator: ArtifactLocator
    cutover_execution_result_digest: str
    tripartite_cutover_digest: str
    effective_cutover_at_utc: str
    disqualifying_evidence_locators: tuple[ArtifactLocator, ...]
    rollback_prestate_locator: ArtifactLocator
    rollback_toggle_event_locator: ArtifactLocator
    feature_flag_ack_locator: ArtifactLocator
    rollback_drain_locator: ArtifactLocator
    feature_flag_readback_locator: ArtifactLocator
    rollback_query_log_locator: ArtifactLocator
    incident_rollback_result_locator: ArtifactLocator
    incident_rollback_effect_proof_locator: ArtifactLocator
    final_legacy_readback_locator: ArtifactLocator
    final_legacy_readback_digest: str
    gateway_id_set_digest: str
    transition_probe_id_set_digest: str
    legacy_id_set_digest: str
    injected_id_set_digest: str
    completed_id_set_digest: str
    gateway_success_count: int
    legacy_success_count: int
    transition_probe_count: int
    transition_duration_ms: int
    final_flag_enabled: bool
    write_plane_and_ibvi_ads_preserved: bool
    missing_count: int
    duplicate_count: int
    disallowed_route_count: int
    error_count: int
    effective_legacy_path_transition_at_utc: str
    completed_at_utc: str
    clock_attestation_locator: ArtifactLocator
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        lbl = self._LABEL
        self._validate_locators()
        _strict_id(self.incident_rollback_receipt_id, field_name=f"{lbl}.incident_rollback_receipt_id")
        cutover_us = _validate_cutover_ref(
            self.cutover_execution_result_locator, self.cutover_execution_result_digest,
            self.tripartite_cutover_digest, self.effective_cutover_at_utc, label=lbl,
        )
        object.__setattr__(self, "disqualifying_evidence_locators", _validate_disqualifying(self.disqualifying_evidence_locators, label=lbl))
        _require_locator_digest_pair(
            self.final_legacy_readback_locator, self.final_legacy_readback_digest,
            expected_type=CONSUMER_DEPLOYMENT_READBACK_SCHEMA,
            loc_field=f"{lbl}.final_legacy_readback_locator", digest_field=f"{lbl}.final_legacy_readback_digest",
        )
        for name in self._DIGEST_FIELDS:
            require_sha256(getattr(self, name), field_name=f"{lbl}.{name}")
        for attr in ("gateway_success_count", "legacy_success_count", "transition_probe_count"):
            _safe_int(getattr(self, attr), field_name=f"{lbl}.{attr}", minimum=1)
        dur = _safe_int(self.transition_duration_ms, field_name=f"{lbl}.transition_duration_ms", minimum=0)
        if dur > MAX_TRANSITION_DURATION_MS:
            raise ClosedValidationError(f"{lbl}.transition_duration_ms: exceeds {MAX_TRANSITION_DURATION_MS} ms")
        for zero_attr in ("missing_count", "duplicate_count", "disallowed_route_count", "error_count"):
            _require_exact_int(getattr(self, zero_attr), expected=0, field_name=f"{lbl}.{zero_attr}")
        require_literal_false(self.final_flag_enabled, field_name=f"{lbl}.final_flag_enabled")
        require_literal_true(self.write_plane_and_ibvi_ads_preserved, field_name=f"{lbl}.write_plane_and_ibvi_ads_preserved")
        _validate_transition_times(cutover_us, self.effective_legacy_path_transition_at_utc, self.completed_at_utc, label=lbl)
        _verify_p1_integrity(self.integrity, self.to_dict, label=lbl)


def validate_incident_rollback_target_subject(
    subject: Mapping[str, Any] | IncidentRollbackTarget, incident_result: IncidentRollbackResult | None = None
) -> IncidentRollbackTarget:
    """Enforce closed 18-key ``incident_rollback_target`` subject and, if given, exact parity with ``incident_result``."""
    lbl = "incident_rollback_target_subject"
    if isinstance(subject, IncidentRollbackTarget):
        if type(subject) is not IncidentRollbackTarget:
            raise ClosedValidationError(f"{lbl}: expected IncidentRollbackTarget, got {type(subject).__name__}")
        subject = subject.to_dict()
    parsed = IncidentRollbackTarget.from_dict(subject, label=lbl)
    if incident_result is None:
        return parsed
    checked = _reparse_p1(incident_result, IncidentRollbackResult, label=f"{lbl}.incident_result")
    for name in _SUBJECT_RESULT_PARITY:
        a, b = getattr(parsed, name), getattr(checked, name)
        if name == "disqualifying_evidence_locators":
            if [canonicalize_jcs(x.to_dict()) for x in a] != [canonicalize_jcs(x.to_dict()) for x in b]:
                raise ClosedValidationError(f"{lbl}.{name}: does not match incident_rollback_result.{name}")
        else:
            _require_same_identity(a, b, message=f"{lbl}.{name}: does not match incident_rollback_result.{name}")
    return parsed


__all__ = [
    "DISQUALIFYING_EVIDENCE_SCHEMAS",
    "INCIDENT_ROLLBACK_ACTION",
    "INCIDENT_ROLLBACK_DAG_SLOT",
    "INCIDENT_ROLLBACK_RECEIPT_SCHEMA",
    "INCIDENT_ROLLBACK_RESULT_SCHEMA",
    "INCIDENT_ROLLBACK_SCHEMAS",
    "INCIDENT_ROLLBACK_TARGET_KEYS",
    "INCIDENT_ROLLBACK_TARGET_KIND",
    "IncidentRollbackReceipt",
    "IncidentRollbackResult",
    "IncidentRollbackTarget",
    "validate_incident_rollback_target_subject",
]
