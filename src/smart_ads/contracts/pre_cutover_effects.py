"""Closed pre-cutover effect subjects and P1 execution results (ADR-0001 §§12.3, 12.7).

`WorkloadIdentityTarget` / `DeploymentTarget` are the discriminated authorization subjects for the two
pre-cutover effects; `WorkloadIdentityExecutionResult` / `DeploymentConfigExecutionResult` are the closed P1
envelopes those effects produce. The public subject validators re-parse both sides and enforce exact
field parity between a subject and its execution result.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final, Literal, TypeVar

from smart_ads.contracts.activation_reconciliation import (
    CONSUMER_REPOSITORY,
    RUN_CONTEXT_SCHEMA,
    SmartAdsLiveReadActivationReceipt,
    require_prefixed_ref,
    require_sha256,
)
from smart_ads.contracts.effects import (
    EffectProof,
    _P1EnvelopeBase,
    _reparse_p1,
    _strict_id,
    _strict_str,
    _SubjectBase,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity
from smart_ads.contracts.scalars import (
    ClosedValidationError,
    require_exact_keys,
    validate_envelope_timestamp_utc,
    validate_hex40,
)

_S = TypeVar("_S")

DEPLOYMENT_RESULT_VERIFIED_STATUS: Final[str] = "VERIFIED"
_WORKLOAD_IDENTITY_RESULT_SCHEMA: Final[str] = "smart_ads/workload_identity_execution_result/v1"
_DEPLOYMENT_RESULT_SCHEMA: Final[str] = "smart_ads/deployment_config_execution_result/v1"
PRE_CUTOVER_EFFECT_SCHEMAS: Final[tuple[str, ...]] = (_DEPLOYMENT_RESULT_SCHEMA, _WORKLOAD_IDENTITY_RESULT_SCHEMA)
_LIVE_READ_ACTIVATION_SCHEMA: Final[str] = SmartAdsLiveReadActivationReceipt.SCHEMA
_EFFECT_PROOF_SCHEMA: Final[str] = EffectProof.SCHEMA


def _require_subject_kind(value: object, *, expected: str, label: str) -> None:
    if _strict_str(value, field_name=f"{label}.subject_kind") != expected:
        raise ClosedValidationError(f"{label}.subject_kind: expected {expected!r}")


def _require_tenant_and_cell(obj: Any, *, label: str) -> None:
    require_prefixed_ref(obj.tenant_ref, field_name=f"{label}.tenant_ref", prefix="tenant")
    require_prefixed_ref(obj.cell_ref, field_name=f"{label}.cell_ref", prefix="cell")


def _require_verified(value: object, *, label: str) -> None:
    if _strict_str(value, field_name=f"{label}.verification_status") != DEPLOYMENT_RESULT_VERIFIED_STATUS:
        raise ClosedValidationError(f"{label}.verification_status: expected {DEPLOYMENT_RESULT_VERIFIED_STATUS!r}")


def _subject_loc(m: Mapping[str, Any], key: str, expected_type: str) -> ArtifactLocator:
    return ArtifactLocator.from_dict(m[key], expected_type=expected_type)


@dataclass(frozen=True, slots=True)
class WorkloadIdentityTarget(_SubjectBase):
    """Discriminated `workload_identity_target` authorization subject (ADR-0001 §12.3)."""
    SUBJECT_KIND: ClassVar[str] = "workload_identity_target"
    KEYS: ClassVar[frozenset[str]] = frozenset(
        "subject_kind migration_run_context_locator tenant_ref cell_ref workload_identity_spec_digest"
        " target_principal_ref live_read_activation_receipt_locator".split()
    )
    _LABEL: ClassVar[str] = "workload_identity_target"
    migration_run_context_locator: ArtifactLocator
    tenant_ref: str
    cell_ref: str
    workload_identity_spec_digest: str
    target_principal_ref: str
    live_read_activation_receipt_locator: ArtifactLocator
    subject_kind: Literal["workload_identity_target"] = "workload_identity_target"

    def __post_init__(self) -> None:
        label = self._LABEL
        _require_subject_kind(self.subject_kind, expected=self.SUBJECT_KIND, label=label)
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=RUN_CONTEXT_SCHEMA)
        _require_tenant_and_cell(self, label=label)
        require_sha256(self.workload_identity_spec_digest, field_name=f"{label}.workload_identity_spec_digest")
        require_prefixed_ref(self.target_principal_ref, field_name=f"{label}.target_principal_ref", prefix="principal")
        _typed_locator(
            self.live_read_activation_receipt_locator,
            field_name=f"{label}.live_read_activation_receipt_locator", expected_type=_LIVE_READ_ACTIVATION_SCHEMA,
        )

    @classmethod
    def from_dict(cls, data: object) -> WorkloadIdentityTarget:
        m = require_exact_keys(data, cls.KEYS, label=cls._LABEL)
        return cls(
            migration_run_context_locator=_subject_loc(m, "migration_run_context_locator", RUN_CONTEXT_SCHEMA),
            tenant_ref=m["tenant_ref"], cell_ref=m["cell_ref"],
            workload_identity_spec_digest=m["workload_identity_spec_digest"],
            target_principal_ref=m["target_principal_ref"],
            live_read_activation_receipt_locator=_subject_loc(m, "live_read_activation_receipt_locator", _LIVE_READ_ACTIVATION_SCHEMA),
            subject_kind=m["subject_kind"],
        )


@dataclass(frozen=True, slots=True)
class DeploymentTarget(_SubjectBase):
    """Discriminated `deployment_target` authorization subject (ADR-0001 §§12.3, 12.7)."""
    SUBJECT_KIND: ClassVar[str] = "deployment_target"
    KEYS: ClassVar[frozenset[str]] = frozenset(
        "subject_kind migration_run_context_locator workload_identity_effect_proof_locator tenant_ref cell_ref"
        " deployment_configuration_digest target_runtime_ref".split()
    )
    _LABEL: ClassVar[str] = "deployment_target"
    migration_run_context_locator: ArtifactLocator
    workload_identity_effect_proof_locator: ArtifactLocator
    tenant_ref: str
    cell_ref: str
    deployment_configuration_digest: str
    target_runtime_ref: str
    subject_kind: Literal["deployment_target"] = "deployment_target"

    def __post_init__(self) -> None:
        label = self._LABEL
        _require_subject_kind(self.subject_kind, expected=self.SUBJECT_KIND, label=label)
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=RUN_CONTEXT_SCHEMA)
        _typed_locator(
            self.workload_identity_effect_proof_locator,
            field_name=f"{label}.workload_identity_effect_proof_locator", expected_type=_EFFECT_PROOF_SCHEMA,
        )
        _require_tenant_and_cell(self, label=label)
        require_sha256(self.deployment_configuration_digest, field_name=f"{label}.deployment_configuration_digest")
        require_prefixed_ref(self.target_runtime_ref, field_name=f"{label}.target_runtime_ref", prefix="runtime")

    @classmethod
    def from_dict(cls, data: object) -> DeploymentTarget:
        m = require_exact_keys(data, cls.KEYS, label=cls._LABEL)
        return cls(
            migration_run_context_locator=_subject_loc(m, "migration_run_context_locator", RUN_CONTEXT_SCHEMA),
            workload_identity_effect_proof_locator=_subject_loc(m, "workload_identity_effect_proof_locator", _EFFECT_PROOF_SCHEMA),
            tenant_ref=m["tenant_ref"], cell_ref=m["cell_ref"],
            deployment_configuration_digest=m["deployment_configuration_digest"],
            target_runtime_ref=m["target_runtime_ref"], subject_kind=m["subject_kind"],
        )


@dataclass(frozen=True, slots=True)
class WorkloadIdentityExecutionResult(_P1EnvelopeBase):
    """Closed P1 `smart_ads/workload_identity_execution_result/v1` envelope (ADR-0001 §12.7)."""
    SCHEMA: ClassVar[str] = _WORKLOAD_IDENTITY_RESULT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator tenant_ref cell_ref workload_identity_spec_digest"
        " provisioned_principal_ref verification_status verified_at_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "workload_identity_execution_result"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({"migration_run_context_locator": RUN_CONTEXT_SCHEMA})
    migration_run_context_locator: ArtifactLocator
    tenant_ref: str
    cell_ref: str
    workload_identity_spec_digest: str
    provisioned_principal_ref: str
    verification_status: str
    verified_at_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=RUN_CONTEXT_SCHEMA)
        _require_tenant_and_cell(self, label=label)
        require_sha256(self.workload_identity_spec_digest, field_name=f"{label}.workload_identity_spec_digest")
        require_prefixed_ref(self.provisioned_principal_ref, field_name=f"{label}.provisioned_principal_ref", prefix="principal")
        _require_verified(self.verification_status, label=label)
        validate_envelope_timestamp_utc(self.verified_at_utc, field_name=f"{label}.verified_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


@dataclass(frozen=True, slots=True)
class DeploymentConfigExecutionResult(_P1EnvelopeBase):
    """Closed P1 `smart_ads/deployment_config_execution_result/v1` envelope (ADR-0001 §12.7)."""
    SCHEMA: ClassVar[str] = _DEPLOYMENT_RESULT_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema migration_run_context_locator tenant_ref cell_ref deployment_configuration_digest target_runtime_ref"
        " consumer_repository consumer_commit_sha deployed_release_id runtime_binary_sha256"
        " verification_status verified_at_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "deployment_config_execution_result"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({"migration_run_context_locator": RUN_CONTEXT_SCHEMA})
    migration_run_context_locator: ArtifactLocator
    tenant_ref: str
    cell_ref: str
    deployment_configuration_digest: str
    target_runtime_ref: str
    consumer_repository: str
    consumer_commit_sha: str
    deployed_release_id: str
    runtime_binary_sha256: str
    verification_status: str
    verified_at_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _typed_locator(self.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator", expected_type=RUN_CONTEXT_SCHEMA)
        _require_tenant_and_cell(self, label=label)
        require_sha256(self.deployment_configuration_digest, field_name=f"{label}.deployment_configuration_digest")
        require_prefixed_ref(self.target_runtime_ref, field_name=f"{label}.target_runtime_ref", prefix="runtime")
        if _strict_str(self.consumer_repository, field_name=f"{label}.consumer_repository") != CONSUMER_REPOSITORY:
            raise ClosedValidationError(f"{label}.consumer_repository: expected {CONSUMER_REPOSITORY!r}")
        validate_hex40(_strict_str(self.consumer_commit_sha, field_name=f"{label}.consumer_commit_sha"), field_name=f"{label}.consumer_commit_sha")
        _strict_id(self.deployed_release_id, field_name=f"{label}.deployed_release_id")
        require_sha256(self.runtime_binary_sha256, field_name=f"{label}.runtime_binary_sha256")
        _require_verified(self.verification_status, label=label)
        validate_envelope_timestamp_utc(self.verified_at_utc, field_name=f"{label}.verified_at_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)


def _reparse_subject(obj: object, cls: type[_S], *, label: str) -> _S:
    if type(obj) is not cls:
        raise ClosedValidationError(f"{label}: expected {cls.__name__}, got {type(obj).__name__}")
    try:
        raw = obj.to_dict()  # type: ignore[attr-defined]
    except Exception as exc:
        raise ClosedValidationError(f"{label}: corrupted subject: {exc}") from None
    return cls.from_dict(raw)  # type: ignore[attr-defined, no-any-return]


def _require_parity(subject: object, result: object, pairs: tuple[tuple[str, str], ...], *, label: str) -> None:
    for subject_field, result_field in pairs:
        if getattr(subject, subject_field) != getattr(result, result_field):
            raise ClosedValidationError(f"{label}.{result_field}: must equal subject.{subject_field}")


_WORKLOAD_IDENTITY_PARITY: Final[tuple[tuple[str, str], ...]] = (
    ("migration_run_context_locator", "migration_run_context_locator"),
    ("tenant_ref", "tenant_ref"),
    ("cell_ref", "cell_ref"),
    ("workload_identity_spec_digest", "workload_identity_spec_digest"),
    ("target_principal_ref", "provisioned_principal_ref"),
)
_DEPLOYMENT_PARITY: Final[tuple[tuple[str, str], ...]] = (
    ("migration_run_context_locator", "migration_run_context_locator"),
    ("tenant_ref", "tenant_ref"),
    ("cell_ref", "cell_ref"),
    ("deployment_configuration_digest", "deployment_configuration_digest"),
    ("target_runtime_ref", "target_runtime_ref"),
)


def validate_workload_identity_subject(
    subject: object, result: object | None = None, *, require_signed: bool = False,
) -> WorkloadIdentityTarget:
    """Re-validate a `WorkloadIdentityTarget` and, when given, its result's exact field parity."""
    subj = _reparse_subject(subject, WorkloadIdentityTarget, label="workload_identity_target")
    if result is not None:
        res = _reparse_p1(result, WorkloadIdentityExecutionResult, label="workload_identity_execution_result", require_signed=require_signed)
        _require_parity(subj, res, _WORKLOAD_IDENTITY_PARITY, label="workload_identity_execution_result")
    return subj


def validate_deployment_subject(
    subject: object, result: object | None = None, *, require_signed: bool = False,
) -> DeploymentTarget:
    """Re-validate a `DeploymentTarget` and, when given, its result's exact ADR §12.7 field parity."""
    subj = _reparse_subject(subject, DeploymentTarget, label="deployment_target")
    if result is not None:
        res = _reparse_p1(result, DeploymentConfigExecutionResult, label="deployment_config_execution_result", require_signed=require_signed)
        _require_parity(subj, res, _DEPLOYMENT_PARITY, label="deployment_config_execution_result")
    return subj


__all__ = [
    "DEPLOYMENT_RESULT_VERIFIED_STATUS", "DeploymentConfigExecutionResult", "DeploymentTarget",
    "PRE_CUTOVER_EFFECT_SCHEMAS", "WorkloadIdentityExecutionResult", "WorkloadIdentityTarget",
    "validate_deployment_subject", "validate_workload_identity_subject",
]
