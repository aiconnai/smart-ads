"""Shadow-mode activation and daily/weekly acceptance chain verifiers (ADR-0001 §§11.1, 12.3; Subprojeto 13).

Every artifact is resolved through the immutable cell object store with Layer-3 locator digests, P1 parsing
and signatures; every rejection raises ``ClosedValidationError``.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
import datetime
from types import MappingProxyType
from typing import Any, Final, TypeVar

from smart_ads.analytics.reporting import ReportExecution
from smart_ads.application.curation_pipeline import verify_operational_read_evidence
from smart_ads.application.gate3_verification import authenticate_clock_attestation, verify_clock_monotonicity
from smart_ads.application.non_pr4_effect_verification import derive_report_lineage_read_locators, verify_non_pr4_four_record_effect_proof
from smart_ads.application.predecessor_validators import _check_store_and_verifier, _load_verified_p1_dict, _load_verified_p1_model, _ts_us
from smart_ads.contracts.activation_reconciliation import require_prefixed_ref
from smart_ads.contracts.consumer import ConsumerDeploymentReadback, ConsumerFeatureFlagContract, IbviAdsDelegationContext
from smart_ads.contracts.effects import EffectProof, _typed_locator, sort_artifact_locators
from smart_ads.contracts.gate3 import MAXIMUM_CLOCK_UNCERTAINTY_MS
from smart_ads.contracts.jcs import ArtifactLocator, canonicalize_jcs
from smart_ads.contracts.numerics import PHASE1_BASE_METRICS
from smart_ads.contracts.operational_evidence import OperationalReadEvidence
from smart_ads.contracts.scalars import ClosedValidationError, validate_ed25519_key_id
from smart_ads.contracts.seam import LegacySeamRelease, SeamParityRecord
from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken
from smart_ads.contracts.shadow_calendar import LIVE_CERTIFICATION_HEAD_SCHEMA, REPORTING_TIMEZONE, AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import (
    DAILY_TOKEN_COUNT, LIVE_CERTIFICATION_CERTIFICATE_SCHEMA, SHADOW_ROUTING_TARGET, WEEKLY_TOKEN_COUNT, ShadowModeActivationResult,
    validate_shadow_target_subject,
)
from smart_ads.ports.cell_runtime import ClockAttestation, ResolvedLiveCertificationState
from smart_ads.ports.consumer import P1SignatureVerifierPort
from smart_ads.ports.storage import CellObjectStorePort

_T = TypeVar("_T")
_ACT: Final[str] = "shadow_mode_activation"
_RESOLVED: Final[str] = "resolved_live_certification"
_SHADOW_ACTION: Final[str] = "shadow_mode_enable"
_SHADOW_DAG_SLOT: Final[str] = "shadow_mode_effect_proof"
_ACCEPTED: Final[str] = "accepted"
_PARITY_PASS: Final[str] = "PASS"
_OPERATIONAL_READ: Final[str] = "operational_read"
_EPOCH: Final[datetime.datetime] = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
# Phase 1 America/Sao_Paulo uses a fixed UTC-03:00 offset (no tzdata in pure-layer wheels).
_LOCAL_OFFSET: Final[datetime.timedelta] = datetime.timedelta(hours=-3)
_ONE_WEEK: Final[datetime.timedelta] = datetime.timedelta(days=7)
_METRIC_SET: Final[tuple[str, ...]] = tuple(sorted(PHASE1_BASE_METRICS))
_READ_FIELDS: Final[tuple[str, ...]] = ("operational_read_evidence_locators", "operational_read_effect_proof_locators", "operational_read_effect_proof_set_digest")
_SHADOW_PREDECESSOR_TYPES: Final[frozenset[str]] = frozenset({"smart_ads/certification_7b_record/v1", LIVE_CERTIFICATION_HEAD_SCHEMA,
    LegacySeamRelease.SCHEMA, SeamParityRecord.SCHEMA, ConsumerDeploymentReadback.SCHEMA, IbviAdsDelegationContext.SCHEMA})


@dataclass(frozen=True, slots=True)
class VerifiedShadowModeActivation:
    """Fully resolved shadow-mode activation result with its authorization expiry and clock bounds."""
    activation: ShadowModeActivationResult
    activation_locator: ArtifactLocator
    authorization_valid_until_utc: str
    live_certification_semantics_verified: bool
    clock_lower_us: int | None
    clock_upper_us: int | None


@dataclass(frozen=True, slots=True)
class VerifiedAcceptanceChain:
    """Fully resolved daily (5) or weekly (4) acceptance token chain bound to one live certification head."""
    profile: AcceptanceProfile
    calendar: BusinessCalendar
    tokens: tuple[DailyAcceptanceToken, ...] | tuple[WeeklyAcceptanceToken, ...]
    head_locator: ArtifactLocator
    head_epoch: int
    certified_fingerprint_digest: str
    operational_read_evidence_locators: tuple[ArtifactLocator, ...]
    operational_read_effect_proof_locators: tuple[ArtifactLocator, ...]
    live_certification_semantics_verified: bool


@dataclass(frozen=True, slots=True)
class _Loader:
    store: CellObjectStorePort
    verifier: P1SignatureVerifierPort | None
    require_signed: bool

    def model(self, locator: ArtifactLocator, cls: type[_T], *, label: str) -> _T:
        return _load_verified_p1_model(self.store, locator, cls, signature_verifier=self.verifier, require_signed=self.require_signed, label=label)


@dataclass(frozen=True, slots=True)
class _ChainSpec:
    cls: type[Any]
    count: int
    decision_field: str
    report_field: str
    period_fields: tuple[str, str]
    label: str


@dataclass(frozen=True, slots=True)
class _ChainRequest:
    token_locators: object
    acceptance_profile_locator: object
    expected_certificate_locator: object
    require_live_certification_state: object
    window: tuple[object, object]
    expected_operator_key_ids: object
    resolved_live_certification: object


@dataclass(frozen=True, slots=True)
class _ChainContext:
    loader: _Loader
    spec: _ChainSpec
    profile: AcceptanceProfile
    profile_locator: ArtifactLocator
    calendar: BusinessCalendar
    certificate_locator: ArtifactLocator | None
    window: tuple[int | None, int | None]
    operator_key_ids: Mapping[str, str] | None
    resolved: ResolvedLiveCertificationState | None


_DAILY: Final[_ChainSpec] = _ChainSpec(DailyAcceptanceToken, DAILY_TOKEN_COUNT, "operator_decision", "report_execution_locator",
                                        ("business_date", "business_date"), "daily_acceptance_chain")
_WEEKLY: Final[_ChainSpec] = _ChainSpec(WeeklyAcceptanceToken, WEEKLY_TOKEN_COUNT, "operational_decision", "draft_report_evidence_locator",
                                         ("week_start_date", "week_end_date"), "weekly_acceptance_chain")


def _key(locator: ArtifactLocator) -> bytes:
    return canonicalize_jcs(locator.to_dict())


def _require_bool(value: object, *, field_name: str) -> bool:
    if type(value) is not bool:
        raise ClosedValidationError(f"{field_name}: expected bool")
    return value


def _require_equal(observed: object, expected: object, *, field_name: str) -> None:
    if type(observed) is not type(expected) or observed != expected:
        raise ClosedValidationError(f"{field_name}: expected {expected!r}, got {observed!r}")


def _make_loader(store: object, signature_verifier: object, require_signed: object) -> _Loader:
    return _Loader(*_check_store_and_verifier(store, signature_verifier, require_signed))


def _date_of_us(instant_us: int) -> datetime.date:
    return (_EPOCH + datetime.timedelta(microseconds=instant_us) + _LOCAL_OFFSET).date()


def _check_resolved_state(resolved: object, *, required: bool, expect: Mapping[str, object], not_before_us: int | None,
                          anchor: str) -> ResolvedLiveCertificationState | None:
    """Revalidate a `ResolvedLiveCertificationState`, pin its identity fields and bound its certificate validity."""
    if resolved is None:
        if required:
            raise ClosedValidationError(f"{_RESOLVED}: required when require_live_certification_state=True")
        return None
    if type(resolved) is not ResolvedLiveCertificationState:
        raise ClosedValidationError(f"{_RESOLVED}: expected ResolvedLiveCertificationState")
    fresh = replace(resolved)
    for name, expected in expect.items():
        if expected is not None:
            _require_equal(getattr(fresh, name), expected, field_name=f"{_RESOLVED}.{name}")
    valid_until = _ts_us(fresh.certificate_valid_until_utc, field_name=f"{_RESOLVED}.certificate_valid_until_utc")
    if not_before_us is not None and valid_until < not_before_us:
        raise ClosedValidationError(f"{_RESOLVED}.certificate_valid_until_utc: precedes {anchor}")
    return fresh


def _verify_clocks(clock: object, previous_clock: object, *, loader: _Loader) -> tuple[int | None, int | None]:
    if clock is None:
        if loader.require_signed:
            raise ClosedValidationError("clock: ClockAttestation required when require_signed=True")
        if previous_clock is not None:
            raise ClosedValidationError("previous_clock: requires clock")
        return None, None
    auth: dict[str, Any] = {"store": loader.store, "signature_verifier": loader.verifier, "require_signed": loader.require_signed}
    current = authenticate_clock_attestation(clock, field_name="clock", **auth)
    if previous_clock is not None:
        verify_clock_monotonicity(authenticate_clock_attestation(previous_clock, field_name="previous_clock", **auth), current)
    return current.verify_freshness(configured_max_uncertainty_ms=MAXIMUM_CLOCK_UNCERTAINTY_MS)


def _load_activation(loader: _Loader, activation_locator: object) -> tuple[ShadowModeActivationResult, ArtifactLocator]:
    schema = ShadowModeActivationResult.SCHEMA
    checked_loc = _typed_locator(activation_locator, field_name="activation_locator", expected_type=schema)
    raw = _load_verified_p1_dict(loader.store, checked_loc, expected_schema=schema, core_keys=ShadowModeActivationResult.CORE_KEYS,
                                 signature_verifier=loader.verifier, require_signed=loader.require_signed, label="shadow_mode_activation_result")
    activation = ShadowModeActivationResult.from_dict(raw, require_signed=loader.require_signed)
    if canonicalize_jcs(activation.to_dict()) != canonicalize_jcs(raw):
        raise ClosedValidationError("shadow_mode_activation_result: parsed canonical bytes diverged")
    return activation, checked_loc


def _activation_binding_checks(a: ShadowModeActivationResult, readback: Any, flag: Any, delegation: Any, parity: Any,
                               release: Any) -> tuple[tuple[str, object, object], ...]:
    run, rb, ff = a.migration_run_context_locator, "consumer_deployment_readback", "consumer_feature_flag_contract"
    return (
        (f"{rb}.migration_run_context_locator", readback.migration_run_context_locator, run), (f"{ff}.migration_run_context_locator", flag.migration_run_context_locator, run),
        ("seam_parity_record.migration_run_context_locator", parity.migration_run_context_locator, run), ("seam_parity_record.parity_status", parity.parity_status, _PARITY_PASS),
        ("legacy_seam_release.migration_run_context_locator", release.migration_run_context_locator, run),
        ("seam_parity_record.legacy_seam_release_locator", parity.legacy_seam_release_locator, a.legacy_seam_release_locator),
        (f"{ff}.flag_key", flag.flag_key, a.flag_key), (f"{rb}.live_flag_key", readback.live_flag_key, a.flag_key),
        (f"{rb}.feature_flag_contract_locator", readback.feature_flag_contract_locator, a.consumer_feature_flag_contract_locator),
        (f"{rb}.ibvi_ads_delegation_contract_locator", readback.ibvi_ads_delegation_contract_locator, flag.ibvi_ads_delegation_contract_locator),
        (f"{ff}.consumer_repository", flag.consumer_repository, a.consumer_repository), (f"{rb}.consumer_repository", readback.consumer_repository, a.consumer_repository),
        (f"{ff}.consumer_commit_sha", flag.consumer_commit_sha, a.consumer_commit_sha), (f"{rb}.consumer_commit_sha", readback.consumer_commit_sha, a.consumer_commit_sha),
        (f"{ff}.default_enabled", flag.default_enabled, a.default_enabled), (f"{rb}.live_default_enabled", readback.live_default_enabled, a.default_enabled),
        ("ibvi_ads_delegation_context.tenant_ref", delegation.tenant_ref, a.tenant_ref), ("ibvi_ads_delegation_context.binding_ref", delegation.binding_ref, a.binding_ref),
        ("ibvi_ads_delegation_context.route", delegation.route, SHADOW_ROUTING_TARGET), ("routing_target", a.routing_target, SHADOW_ROUTING_TARGET),
        (f"{ff}.enabled_smart_ads_route", flag.enabled_smart_ads_route, a.routing_target),
        (f"{rb}.live_enabled_smart_ads_route", readback.live_enabled_smart_ads_route, flag.enabled_smart_ads_route), (f"{rb}.live_disabled_legacy_route", readback.live_disabled_legacy_route, flag.disabled_legacy_route),
    )


def _verify_activation_order(a: ShadowModeActivationResult, readback: Any, delegation: Any, parity: Any) -> None:
    def us(value: object, name: str) -> int:
        return _ts_us(value, field_name=f"{_ACT}.{name}")
    activated = us(a.activated_at_utc, "activated_at_utc")
    expires = us(a.shadow_authorization_expires_at_utc, "shadow_authorization_expires_at_utc")
    ordered = (
        ("ibvi_ads_delegation_context.issued_at_utc", us(delegation.issued_at_utc, "delegation.issued_at_utc") <= activated),
        ("ibvi_ads_delegation_context.valid_until_utc", expires <= us(delegation.valid_until_utc, "delegation.valid_until_utc")),
        ("consumer_deployment_readback.captured_at_utc", us(readback.captured_at_utc, "readback.captured_at_utc") <= activated),
        ("seam_parity_record.evaluated_at_utc", us(parity.evaluated_at_utc, "parity.evaluated_at_utc") <= activated),
    )
    for name in (name for name, ok in ordered if not ok):
        raise ClosedValidationError(f"{_ACT}.{name}: violates activation causality")


def _verify_activation_bindings(loader: _Loader, a: ShadowModeActivationResult) -> None:
    readback = loader.model(a.consumer_deployment_readback_locator, ConsumerDeploymentReadback, label=f"{_ACT}.consumer_deployment_readback")
    flag = loader.model(a.consumer_feature_flag_contract_locator, ConsumerFeatureFlagContract, label=f"{_ACT}.consumer_feature_flag_contract")
    delegation = loader.model(a.ibvi_ads_delegation_context_locator, IbviAdsDelegationContext, label=f"{_ACT}.ibvi_ads_delegation_context")
    parity = loader.model(a.seam_parity_record_locator, SeamParityRecord, label=f"{_ACT}.seam_parity_record")
    release = loader.model(a.legacy_seam_release_locator, LegacySeamRelease, label=f"{_ACT}.legacy_seam_release")
    for name, observed, expected in _activation_binding_checks(a, readback, flag, delegation, parity, release):
        _require_equal(observed, expected, field_name=f"{_ACT}.{name}")
    _verify_activation_order(a, readback, delegation, parity)


def _verify_activation_effect(loader: _Loader, a: ShadowModeActivationResult, a_loc: ArtifactLocator, proof_loc: object,
                              key_ids: object, allow_unpinned: bool, upper_us: int | None) -> None:
    proof, auth, _ = verify_non_pr4_four_record_effect_proof(
        store=loader.store, effect_proof_locator=proof_loc, expected_action=_SHADOW_ACTION,  # type: ignore[arg-type]
        expected_dag_slot=_SHADOW_DAG_SLOT, expected_result_schema=ShadowModeActivationResult.SCHEMA,
        expected_result_locator=a_loc, subject_validator=lambda subj: validate_shadow_target_subject(subj, a),
        signature_verifier=loader.verifier, require_signed=loader.require_signed, expected_key_ids=key_ids,  # type: ignore[arg-type]
        required_predecessor_types=_SHADOW_PREDECESSOR_TYPES, allow_unpinned=allow_unpinned, max_verified_at_utc_us=upper_us,
    )
    _require_equal(auth.get("valid_until_utc"), a.shadow_authorization_expires_at_utc, field_name=f"{_ACT}.authorization.valid_until_utc")
    activated = _ts_us(a.activated_at_utc, field_name=f"{_ACT}.activated_at_utc")
    verified = _ts_us(proof.get("verified_at_utc"), field_name=f"{_ACT}.effect_proof.verified_at_utc")
    if not verified <= activated < _ts_us(auth.get("valid_until_utc"), field_name=f"{_ACT}.authorization.valid_until_utc"):
        raise ClosedValidationError(f"{_ACT}.activated_at_utc: must satisfy verified_at_utc <= activated_at_utc < valid_until_utc")
    if upper_us is not None and activated > upper_us:
        raise ClosedValidationError(f"{_ACT}.activated_at_utc: later than the authenticated clock upper bound")


def verify_shadow_mode_activation_result(
    *, store: CellObjectStorePort, activation_locator: ArtifactLocator, effect_proof_locator: ArtifactLocator,
    clock: ClockAttestation | None = None, previous_clock: ClockAttestation | None = None,
    resolved_live_certification: ResolvedLiveCertificationState | None = None, require_live_certification_state: bool = True,
    signature_verifier: P1SignatureVerifierPort | None = None, require_signed: bool = True,
    expected_key_ids: Mapping[str, str] | None = None, allow_unpinned: bool = False,
) -> VerifiedShadowModeActivation:
    """Resolve and cross-check a shadow-mode activation result and its `shadow_mode_enable` effect chain."""
    loader = _make_loader(store, signature_verifier, require_signed)
    require_cert = _require_bool(require_live_certification_state, field_name="require_live_certification_state")
    unpinned = _require_bool(allow_unpinned, field_name="allow_unpinned")
    lower_us, upper_us = _verify_clocks(clock, previous_clock, loader=loader)
    a, checked_loc = _load_activation(loader, activation_locator)
    _verify_activation_bindings(loader, a)
    _verify_activation_effect(loader, a, checked_loc, effect_proof_locator, expected_key_ids, unpinned, upper_us)
    expect = {"head_locator": a.live_certification_head_locator, "certificate_locator": a.live_certification_certificate_locator,
              "certified_fingerprint_digest": a.certified_fingerprint_digest, "tenant_ref": a.tenant_ref, "binding_ref": a.binding_ref}
    expires = a.shadow_authorization_expires_at_utc
    not_before = _ts_us(expires, field_name=f"{_ACT}.shadow_authorization_expires_at_utc")
    checked = _check_resolved_state(resolved_live_certification, required=require_cert, expect=expect, not_before_us=not_before,
                                    anchor="shadow_authorization_expires_at_utc")
    return VerifiedShadowModeActivation(a, checked_loc, expires, checked is not None, lower_us, upper_us)


def _check_window(start: object, end: object) -> tuple[int | None, int | None]:
    start_us, end_us = (None if v is None else _ts_us(v, field_name=f"shadow_window_{n}_utc") for v, n in ((start, "start"), (end, "end")))
    if start_us is not None and end_us is not None and start_us > end_us:
        raise ClosedValidationError("shadow_window_start_utc: must not be after shadow_window_end_utc")
    return start_us, end_us


def _check_operator_key_ids(value: object, *, require_signed: bool) -> Mapping[str, str] | None:
    if value is None:
        if require_signed:
            raise ClosedValidationError("expected_operator_key_ids: required when require_signed=True")
        return None
    if not isinstance(value, Mapping):
        raise ClosedValidationError("expected_operator_key_ids: expected mapping of principal ref -> key id")
    checked: dict[str, str] = {}
    for ref, key_id in value.items():
        principal = require_prefixed_ref(ref, field_name="expected_operator_key_ids[]", prefix="principal")
        checked[principal] = validate_ed25519_key_id(key_id, field_name=f"expected_operator_key_ids[{principal!r}]")
    return MappingProxyType(checked)


def _check_token_locators(values: object, spec: _ChainSpec) -> tuple[ArtifactLocator, ...]:
    field = f"{spec.label}.token_locators"
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise ClosedValidationError(f"{field}: expected sequence of ArtifactLocator")
    locs = tuple(_typed_locator(v, field_name=f"{field}[{i}]", expected_type=spec.cls.SCHEMA) for i, v in enumerate(values))
    if len(locs) != spec.count:
        raise ClosedValidationError(f"{field}: expected exactly {spec.count} locators, got {len(locs)}")
    if len({_key(loc) for loc in locs}) != len(locs):
        raise ClosedValidationError(f"{field}: duplicate token locator")
    return locs


def _verify_profile(profile: AcceptanceProfile, calendar: BusinessCalendar, *, label: str) -> None:
    if profile.business_calendar_digest != profile.business_calendar_locator.content_digest:
        raise ClosedValidationError(f"{label}.acceptance_profile.business_calendar_digest: locator digest mismatch")
    _require_equal(profile.reporting_timezone, REPORTING_TIMEZONE, field_name=f"{label}.acceptance_profile.reporting_timezone")
    _require_equal(calendar.timezone, REPORTING_TIMEZONE, field_name=f"{label}.business_calendar.timezone")
    _require_equal(tuple(profile.metric_set), _METRIC_SET, field_name=f"{label}.acceptance_profile.metric_set")


def _load_chain_context(spec: _ChainSpec, loader: _Loader, req: _ChainRequest) -> tuple[_ChainContext, tuple[Any, ...]]:
    require_cert = _require_bool(req.require_live_certification_state, field_name="require_live_certification_state")
    if require_cert and req.expected_certificate_locator is None:
        raise ClosedValidationError("expected_certificate_locator: required when require_live_certification_state=True")
    cert_loc = None if req.expected_certificate_locator is None else _typed_locator(req.expected_certificate_locator, field_name="expected_certificate_locator", expected_type=LIVE_CERTIFICATION_CERTIFICATE_SCHEMA)
    window = _check_window(*req.window)
    key_ids = _check_operator_key_ids(req.expected_operator_key_ids, require_signed=loader.require_signed)
    locs = _check_token_locators(req.token_locators, spec)
    profile_loc = _typed_locator(req.acceptance_profile_locator, field_name="acceptance_profile_locator", expected_type=AcceptanceProfile.SCHEMA)
    profile = loader.model(profile_loc, AcceptanceProfile, label=f"{spec.label}.acceptance_profile")
    calendar = loader.model(profile.business_calendar_locator, BusinessCalendar, label=f"{spec.label}.business_calendar")
    _verify_profile(profile, calendar, label=spec.label)
    expect = {"head_locator": profile.live_certification_head_locator, "certificate_locator": cert_loc, "certified_fingerprint_digest": profile.certified_fingerprint_digest}
    resolved = _check_resolved_state(req.resolved_live_certification, required=require_cert, expect=expect, not_before_us=None, anchor="")
    tokens = tuple(loader.model(loc, spec.cls, label=f"{spec.label}.tokens[{i}]") for i, loc in enumerate(locs))
    return _ChainContext(loader, spec, profile, profile_loc, calendar, cert_loc, window, key_ids, resolved), tokens


def _period(spec: _ChainSpec, token: Any) -> tuple[datetime.date, datetime.date]:
    start, end = spec.period_fields
    return datetime.date.fromisoformat(getattr(token, start)), datetime.date.fromisoformat(getattr(token, end))


def _verify_token_bindings(ctx: _ChainContext, token: Any, *, label: str) -> None:
    p = ctx.profile
    pairs = (
        ("migration_run_context_locator", p.migration_run_context_locator), ("acceptance_profile_locator", ctx.profile_locator),
        ("business_calendar_locator", p.business_calendar_locator), ("live_certification_head_locator", p.live_certification_head_locator),
        ("live_certification_head_epoch", p.live_certification_head_epoch),
        ("certified_fingerprint_digest", p.certified_fingerprint_digest), (ctx.spec.decision_field, _ACCEPTED),
    )
    for name, expected in pairs:
        _require_equal(getattr(token, name), expected, field_name=f"{label}.{name}")


def _verify_chain_order(ctx: _ChainContext, tokens: tuple[Any, ...]) -> None:
    spec, label = ctx.spec, ctx.spec.label
    reports = [_key(getattr(t, spec.report_field)) for t in tokens]
    if len(set(reports)) != len(reports):
        raise ClosedValidationError(f"{label}.tokens: duplicate {spec.report_field} (each token needs a distinct report)")
    for idx, token in enumerate(tokens):
        observed = getattr(token, spec.cls._PREDECESSOR_FIELD)
        if observed != (None if idx == 0 else tokens[idx - 1].locator()):
            raise ClosedValidationError(f"{label}.tokens[{idx}].{spec.cls._PREDECESSOR_FIELD}: broken predecessor chain")
    start_us, end_us = ctx.window
    if start_us is not None and _period(spec, tokens[0])[0] < _date_of_us(start_us):
        raise ClosedValidationError(f"{label}.tokens[0]: accepted period precedes the shadow window start (local date)")
    if end_us is not None and _period(spec, tokens[-1])[1] > _date_of_us(end_us):
        raise ClosedValidationError(f"{label}.tokens[-1]: accepted period ends after the shadow window end (local date)")


def _verify_decision_times(ctx: _ChainContext, tokens: tuple[Any, ...]) -> int:
    label = ctx.spec.label
    issued = _ts_us(ctx.profile.issued_at_utc, field_name=f"{label}.acceptance_profile.issued_at_utc")
    valid_until = _ts_us(ctx.profile.valid_until_utc, field_name=f"{label}.acceptance_profile.valid_until_utc")
    start_us, end_us = ctx.window
    previous = issued
    for idx, token in enumerate(tokens):
        field = f"{label}.tokens[{idx}].decided_at_utc"
        decided = _ts_us(token.decided_at_utc, field_name=field)
        if not issued <= decided <= valid_until:
            raise ClosedValidationError(f"{field}: outside acceptance profile validity")
        if decided < previous:
            raise ClosedValidationError(f"{field}: decided_at_utc is not monotonic")
        if (start_us is not None and decided < start_us) or (end_us is not None and decided > end_us):
            raise ClosedValidationError(f"{field}: outside shadow window")
        if _date_of_us(decided) < _period(ctx.spec, token)[1]:
            raise ClosedValidationError(f"{field}: local date precedes the end of the accepted period")
        previous = decided
    return previous


def _verify_operator(ctx: _ChainContext, token: Any, *, label: str) -> None:
    ref = token.operator_principal_ref
    if ref not in ctx.profile.operator_roles:
        raise ClosedValidationError(f"{label}.operator_principal_ref: {ref!r} not in acceptance_profile.operator_roles")
    if ctx.operator_key_ids is None:
        return
    expected = ctx.operator_key_ids.get(ref)
    if expected is None or token.integrity is None or token.integrity.key_id != expected:
        raise ClosedValidationError(f"{label}.integrity.key_id: does not match expected_operator_key_ids[{ref!r}]")


def _verify_evidence(ctx: _ChainContext, locator: ArtifactLocator, cache: dict[bytes, ArtifactLocator], *, label: str) -> ArtifactLocator:
    if _key(locator) in cache:
        return cache[_key(locator)]
    loader, profile = ctx.loader, ctx.profile
    evidence = loader.model(locator, OperationalReadEvidence, label=label)
    _require_equal(evidence.migration_run_context_locator, profile.migration_run_context_locator, field_name=f"{label}.migration_run_context_locator")
    admitted, _ = verify_operational_read_evidence(evidence, store=loader.store, signature_verifier=loader.verifier, require_signed=loader.require_signed)
    _require_equal(admitted.collection_purpose, _OPERATIONAL_READ, field_name=f"{label}.admitted.collection_purpose")
    prereq = admitted.purpose_prerequisite_locators
    _require_equal(prereq.live_certification_head_locator, profile.live_certification_head_locator, field_name=f"{label}.admitted.live_certification_head_locator")
    if ctx.certificate_locator is not None:
        _require_equal(prereq.live_certification_certificate_locator, ctx.certificate_locator, field_name=f"{label}.admitted.live_certification_certificate_locator")
    cache[_key(locator)] = evidence.effect_proof_locator
    return evidence.effect_proof_locator


def _check_shadow_ts(ctx: _ChainContext, ts_us: int, *, decided_us: int, field: str) -> None:
    if ctx.window[0] is not None and ts_us < ctx.window[0]:
        raise ClosedValidationError(f"{field}: precedes shadow window start")
    if ts_us > decided_us:
        raise ClosedValidationError(f"{field}: later than decided_at_utc")


def _verify_report_time(ctx: _ChainContext, token: Any, report: ReportExecution, *, label: str) -> None:
    field = f"{label}.report_execution.executed_at_utc"
    executed = _ts_us(report.executed_at_utc, field_name=field)
    start, end = _period(ctx.spec, token)
    if not start <= _date_of_us(executed) <= end:
        raise ClosedValidationError(f"{field}: local date outside the accepted period")
    _check_shadow_ts(ctx, executed, decided_us=_ts_us(token.decided_at_utc, field_name=f"{label}.decided_at_utc"), field=field)


def _verify_token_reads(ctx: _ChainContext, token: Any, cache: dict[bytes, ArtifactLocator], *, label: str) -> None:
    loader, run_loc = ctx.loader, ctx.profile.migration_run_context_locator
    report = loader.model(getattr(token, ctx.spec.report_field), ReportExecution, label=f"{label}.report_execution")
    _require_equal(report.migration_run_context_locator, run_loc, field_name=f"{label}.report_execution.migration_run_context_locator")
    for name in _READ_FIELDS:
        _require_equal(getattr(token, name), getattr(report, name), field_name=f"{label}.{name}")
    _verify_report_time(ctx, token, report, label=label)
    derived = derive_report_lineage_read_locators(store=loader.store, report=report, expected_run_loc=run_loc, signature_verifier=loader.verifier, require_signed=loader.require_signed)
    if tuple(token.operational_read_evidence_locators) != tuple(derived):
        raise ClosedValidationError(f"{label}.operational_read_evidence_locators: differ from the report lineage union")
    proofs = {_key(_verify_evidence(ctx, loc, cache, label=f"{label}.operational_read_evidence[{i}]")) for i, loc in enumerate(derived)}
    if proofs != {_key(loc) for loc in token.operational_read_effect_proof_locators}:
        raise ClosedValidationError(f"{label}.operational_read_effect_proof_locators: differ from evidence-derived proofs")


def _union(tokens: tuple[Any, ...], field: str, expected_type: str) -> tuple[ArtifactLocator, ...]:
    merged = {_key(loc): loc for token in tokens for loc in getattr(token, field)}
    return sort_artifact_locators(merged.values(), expected_type=expected_type, allow_empty=False, field_name=field)


def _finish_chain(ctx: _ChainContext, tokens: tuple[Any, ...]) -> VerifiedAcceptanceChain:
    _verify_chain_order(ctx, tokens)
    last_decided = _verify_decision_times(ctx, tokens)
    _check_resolved_state(ctx.resolved, required=False, expect={}, not_before_us=last_decided, anchor=f"{ctx.spec.label} last decided_at_utc")
    cache: dict[bytes, ArtifactLocator] = {}
    for idx, token in enumerate(tokens):
        label = f"{ctx.spec.label}.tokens[{idx}]"
        _verify_token_bindings(ctx, token, label=label)
        _verify_operator(ctx, token, label=label)
        _verify_token_reads(ctx, token, cache, label=label)
    p = ctx.profile
    return VerifiedAcceptanceChain(
        p, ctx.calendar, tokens, p.live_certification_head_locator, p.live_certification_head_epoch, p.certified_fingerprint_digest,
        _union(tokens, "operational_read_evidence_locators", OperationalReadEvidence.SCHEMA),
        _union(tokens, "operational_read_effect_proof_locators", EffectProof.SCHEMA), ctx.resolved is not None)


def _verify_daily_parity(ctx: _ChainContext, tokens: tuple[DailyAcceptanceToken, ...], excluded: object, release: object) -> None:
    label = ctx.spec.label
    dates = tuple(t.business_date for t in tokens)
    if len(set(dates)) != len(dates) or not ctx.calendar.is_consecutive_business_dates(dates):
        raise ClosedValidationError(f"{label}: business_date values are not an unbroken calendar business-day slice")
    seen: set[bytes] = set()
    if excluded is not None:
        seen.add(_key(_typed_locator(excluded, field_name="excluded_parity_locator", expected_type=SeamParityRecord.SCHEMA)))
    if release is not None:
        release = _typed_locator(release, field_name="expected_legacy_seam_release_locator", expected_type=LegacySeamRelease.SCHEMA)
    for idx, token in enumerate(tokens):
        field = f"{label}.tokens[{idx}].reconciliation_locator"
        if _key(token.reconciliation_locator) in seen:
            raise ClosedValidationError(f"{field}: reused or excluded SeamParityRecord")
        seen.add(_key(token.reconciliation_locator))
        parity = ctx.loader.model(token.reconciliation_locator, SeamParityRecord, label=field)
        _require_equal(parity.parity_status, _PARITY_PASS, field_name=f"{field}.parity_status")
        _require_equal(parity.migration_run_context_locator, ctx.profile.migration_run_context_locator, field_name=f"{field}.migration_run_context_locator")
        release = release or parity.legacy_seam_release_locator
        _require_equal(parity.legacy_seam_release_locator, release, field_name=f"{field}.legacy_seam_release_locator")
        evaluated = _ts_us(parity.evaluated_at_utc, field_name=f"{field}.evaluated_at_utc")
        if _date_of_us(evaluated) != datetime.date.fromisoformat(token.business_date):
            raise ClosedValidationError(f"{field}.evaluated_at_utc: local date differs from business_date {token.business_date}")
        _check_shadow_ts(ctx, evaluated, decided_us=_ts_us(token.decided_at_utc, field_name=f"{label}.tokens[{idx}].decided_at_utc"), field=f"{field}.evaluated_at_utc")


def _verify_weekly_weeks(ctx: _ChainContext, tokens: tuple[WeeklyAcceptanceToken, ...]) -> None:
    label = ctx.spec.label
    starts = tuple(datetime.date.fromisoformat(t.week_start_date) for t in tokens)
    for idx in range(1, len(starts)):
        if starts[idx] != starts[idx - 1] + _ONE_WEEK:
            raise ClosedValidationError(f"{label}.tokens[{idx}].week_start_date: weeks must be consecutive")
    covered = (datetime.date.fromisoformat(ctx.calendar.covered_start_date), datetime.date.fromisoformat(ctx.calendar.covered_end_date))
    if starts[0] < covered[0] or datetime.date.fromisoformat(tokens[-1].week_end_date) > covered[1]:
        raise ClosedValidationError(f"{label}: weeks are not covered by the business calendar")


def verify_daily_acceptance_chain(
    *, store: CellObjectStorePort, token_locators: Sequence[ArtifactLocator], acceptance_profile_locator: ArtifactLocator,
    excluded_parity_locator: ArtifactLocator | None = None, expected_legacy_seam_release_locator: ArtifactLocator | None = None,
    expected_certificate_locator: ArtifactLocator | None = None, require_live_certification_state: bool = True,
    shadow_window_start_utc: str | None = None, shadow_window_end_utc: str | None = None,
    expected_operator_key_ids: Mapping[str, str] | None = None, signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True, resolved_live_certification: ResolvedLiveCertificationState | None = None,
) -> VerifiedAcceptanceChain:
    """Verify the 5-business-day `DailyAcceptanceToken` chain, its parity records and operational reads."""
    req = _ChainRequest(token_locators, acceptance_profile_locator, expected_certificate_locator, require_live_certification_state,
                        (shadow_window_start_utc, shadow_window_end_utc), expected_operator_key_ids, resolved_live_certification)
    ctx, tokens = _load_chain_context(_DAILY, _make_loader(store, signature_verifier, require_signed), req)
    _verify_daily_parity(ctx, tokens, excluded_parity_locator, expected_legacy_seam_release_locator)
    return _finish_chain(ctx, tokens)


def verify_weekly_acceptance_chain(
    *, store: CellObjectStorePort, token_locators: Sequence[ArtifactLocator], acceptance_profile_locator: ArtifactLocator,
    expected_certificate_locator: ArtifactLocator | None = None, require_live_certification_state: bool = True,
    shadow_window_start_utc: str | None = None, shadow_window_end_utc: str | None = None,
    expected_operator_key_ids: Mapping[str, str] | None = None, signature_verifier: P1SignatureVerifierPort | None = None,
    require_signed: bool = True, resolved_live_certification: ResolvedLiveCertificationState | None = None,
) -> VerifiedAcceptanceChain:
    """Verify the 4-consecutive-week `WeeklyAcceptanceToken` chain and its operational reads."""
    req = _ChainRequest(token_locators, acceptance_profile_locator, expected_certificate_locator, require_live_certification_state,
                        (shadow_window_start_utc, shadow_window_end_utc), expected_operator_key_ids, resolved_live_certification)
    ctx, tokens = _load_chain_context(_WEEKLY, _make_loader(store, signature_verifier, require_signed), req)
    _verify_weekly_weeks(ctx, tokens)
    return _finish_chain(ctx, tokens)


__all__ = ["VerifiedAcceptanceChain", "VerifiedShadowModeActivation", "verify_daily_acceptance_chain", "verify_shadow_mode_activation_result", "verify_weekly_acceptance_chain"]
