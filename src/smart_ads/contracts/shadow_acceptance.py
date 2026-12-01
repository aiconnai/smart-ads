"""Closed P1 daily and weekly shadow acceptance token contracts (ADR-0001 §11.1, Subprojeto 13)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import datetime
import re
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import (
    RUN_CONTEXT_SCHEMA,
    require_prefixed_ref,
    require_sha256,
    require_utc_micros,
)
from smart_ads.contracts.effects import (
    EffectProof,
    _loc_from,
    _P1EnvelopeBase,
    _require_json_list,
    _safe_int,
    _sorted_locator_tuple,
    _split_p1_envelope,
    _strict_id,
    _strict_str,
    _typed_locator,
    _verify_p1_integrity,
)
from smart_ads.contracts.jcs import (
    ADR_P1_DOMAIN_PREFIXES,
    ArtifactLocator,
    P1Integrity,
    canonicalize_jcs,
    jcs_sha256,
)
from smart_ads.contracts.operational_evidence import OperationalReadEvidence
from smart_ads.contracts.scalars import ClosedValidationError

ACCEPTANCE_PROFILE_SCHEMA: Final[str] = "smart_ads/acceptance_profile/v1"
BUSINESS_CALENDAR_SCHEMA: Final[str] = "smart_ads/business_calendar/v1"
LIVE_CERTIFICATION_HEAD_SCHEMA: Final[str] = "smart_ads/live_certification_head/v1"
REPORT_EXECUTION_SCHEMA: Final[str] = "smart_ads/report_execution/v1"
SEAM_PARITY_RECORD_SCHEMA: Final[str] = "smart_ads/seam_parity_record/v1"
DAILY_ACCEPTANCE_TOKEN_SCHEMA: Final[str] = "smart_ads/daily_acceptance_token/v1"
WEEKLY_ACCEPTANCE_TOKEN_SCHEMA: Final[str] = "smart_ads/weekly_acceptance_token/v1"
ACCEPTANCE_DECISIONS: Final[frozenset[str]] = frozenset({"accepted", "rejected"})
_ISO_DATE_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")

_COMMON_CORE_KEYS: Final[frozenset[str]] = frozenset(
    "$schema token_id migration_run_context_locator acceptance_profile_locator business_calendar_locator"
    " live_certification_head_locator live_certification_head_epoch certified_fingerprint_digest"
    " operator_principal_ref decided_at_utc operational_read_evidence_locators"
    " operational_read_effect_proof_locators operational_read_effect_proof_set_digest".split()
)
_COMMON_LOCATOR_FIELDS: Final[Mapping[str, str]] = MappingProxyType({
    "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
    "acceptance_profile_locator": ACCEPTANCE_PROFILE_SCHEMA,
    "business_calendar_locator": BUSINESS_CALENDAR_SCHEMA,
    "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
})
_LIST_LOCATOR_FIELDS: Final[Mapping[str, str]] = MappingProxyType({
    "operational_read_evidence_locators": OperationalReadEvidence.SCHEMA,
    "operational_read_effect_proof_locators": EffectProof.SCHEMA,
})


def require_iso_date(value: object, *, field_name: str) -> datetime.date:
    """Exact ``str`` calendar date in strict ``YYYY-MM-DD`` form (ASCII digits, real date)."""
    checked = _strict_str(value, field_name=field_name)
    if _ISO_DATE_RE.fullmatch(checked) is None:
        raise ClosedValidationError(f"{field_name}: expected YYYY-MM-DD, got {checked!r}")
    try:
        return datetime.date.fromisoformat(checked)
    except ValueError:
        raise ClosedValidationError(f"{field_name}: invalid calendar date {checked!r}") from None


def require_acceptance_decision(value: object, *, field_name: str) -> str:
    """Exact ``str`` equal to ``"accepted"`` or ``"rejected"``."""
    checked = _strict_str(value, field_name=field_name)
    if checked not in ACCEPTANCE_DECISIONS:
        raise ClosedValidationError(f"{field_name}: expected 'accepted' or 'rejected', got {checked!r}")
    return checked


def operational_read_effect_proof_set_digest(locators: tuple[ArtifactLocator, ...]) -> str:
    """JCS SHA-256 over the ordered list of effect-proof locator dicts."""
    return jcs_sha256([loc.to_dict() for loc in locators])


def _validate_common(obj: Any, label: str) -> None:
    _strict_id(obj.token_id, field_name=f"{label}.token_id")
    for name, schema in _COMMON_LOCATOR_FIELDS.items():
        _typed_locator(getattr(obj, name), field_name=f"{label}.{name}", expected_type=schema)
    _safe_int(obj.live_certification_head_epoch, field_name=f"{label}.live_certification_head_epoch", minimum=1)
    require_sha256(obj.certified_fingerprint_digest, field_name=f"{label}.certified_fingerprint_digest")
    require_prefixed_ref(obj.operator_principal_ref, field_name=f"{label}.operator_principal_ref", prefix="principal")
    require_utc_micros(obj.decided_at_utc, field_name=f"{label}.decided_at_utc")
    for name, schema in _LIST_LOCATOR_FIELDS.items():
        locs = _sorted_locator_tuple(getattr(obj, name), field_name=f"{label}.{name}", expected_type=schema)
        object.__setattr__(obj, name, locs)
    digest_field = f"{label}.operational_read_effect_proof_set_digest"
    asserted = require_sha256(obj.operational_read_effect_proof_set_digest, field_name=digest_field)
    expected = operational_read_effect_proof_set_digest(obj.operational_read_effect_proof_locators)
    if asserted != expected:
        raise ClosedValidationError(f"{digest_field}: recomputed {expected!r} != asserted {asserted!r}")


def _validate_predecessor(obj: Any, name: str, label: str) -> None:
    value = getattr(obj, name)
    if value is None:
        return
    pred = _typed_locator(value, field_name=f"{label}.{name}", expected_type=obj.SCHEMA)
    core = {k: v for k, v in obj.to_dict().items() if k != "integrity"}
    own = (obj.locator(), ArtifactLocator.for_canonical_bytes(obj.SCHEMA, canonicalize_jcs(core)))
    if pred.content_digest in {loc.content_digest for loc in own}:
        raise ClosedValidationError(f"{label}.{name}: token cannot be its own predecessor")


def _parse_field(cls: Any, m: Mapping[str, Any], key: str) -> Any:
    label = cls._LABEL
    if key in cls._LOCATOR_FIELDS:
        return _loc_from(m, key, cls._LOCATOR_FIELDS[key])
    if key in _LIST_LOCATOR_FIELDS:
        raw = _require_json_list(m, key, label=label)
        try:
            return tuple(ArtifactLocator.from_dict(item, expected_type=_LIST_LOCATOR_FIELDS[key]) for item in raw)
        except ClosedValidationError as exc:
            raise ClosedValidationError(f"{label}.{key}[]: {exc}") from None
    if key == cls._PREDECESSOR_FIELD:
        return None if m[key] is None else _loc_from(m, key, cls.SCHEMA)
    return m[key]


def _parse_token(cls: Any, data: object, *, require_signed: bool) -> Any:
    m, integrity = _split_p1_envelope(
        data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls._LABEL, require_signed=require_signed,
    )
    kwargs = {key: _parse_field(cls, m, key) for key in cls.CORE_KEYS if key != "$schema"}
    return cls(**kwargs, integrity=integrity)


@dataclass(frozen=True, slots=True)
class DailyAcceptanceToken(_P1EnvelopeBase):
    """Closed P1 `smart_ads/daily_acceptance_token/v1` envelope (one business day)."""
    SCHEMA: ClassVar[str] = DAILY_ACCEPTANCE_TOKEN_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = _COMMON_CORE_KEYS | frozenset(
        "business_date report_execution_locator reconciliation_locator operator_decision"
        " predecessor_daily_token_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "daily_acceptance_token"
    _PREDECESSOR_FIELD: ClassVar[str] = "predecessor_daily_token_locator"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        **_COMMON_LOCATOR_FIELDS,
        "report_execution_locator": REPORT_EXECUTION_SCHEMA,
        "reconciliation_locator": SEAM_PARITY_RECORD_SCHEMA,
    })
    token_id: str
    migration_run_context_locator: ArtifactLocator
    acceptance_profile_locator: ArtifactLocator
    business_calendar_locator: ArtifactLocator
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    certified_fingerprint_digest: str
    business_date: str
    report_execution_locator: ArtifactLocator
    reconciliation_locator: ArtifactLocator
    operator_principal_ref: str
    operator_decision: str
    decided_at_utc: str
    predecessor_daily_token_locator: ArtifactLocator | None
    operational_read_evidence_locators: tuple[ArtifactLocator, ...]
    operational_read_effect_proof_locators: tuple[ArtifactLocator, ...]
    operational_read_effect_proof_set_digest: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _validate_common(self, label)
        require_iso_date(self.business_date, field_name=f"{label}.business_date")
        _typed_locator(self.report_execution_locator, field_name=f"{label}.report_execution_locator", expected_type=REPORT_EXECUTION_SCHEMA)
        _typed_locator(self.reconciliation_locator, field_name=f"{label}.reconciliation_locator", expected_type=SEAM_PARITY_RECORD_SCHEMA)
        require_acceptance_decision(self.operator_decision, field_name=f"{label}.operator_decision")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)
        _validate_predecessor(self, self._PREDECESSOR_FIELD, label)

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> DailyAcceptanceToken:
        token: DailyAcceptanceToken = _parse_token(cls, data, require_signed=require_signed)
        return token

    def to_dict(self) -> dict[str, Any]:
        return _P1EnvelopeBase.to_dict(self)

    def locator(self) -> ArtifactLocator:
        return ArtifactLocator.for_canonical_bytes(self.SCHEMA, canonicalize_jcs(self.to_dict()))


@dataclass(frozen=True, slots=True)
class WeeklyAcceptanceToken(_P1EnvelopeBase):
    """Closed P1 `smart_ads/weekly_acceptance_token/v1` envelope (one Monday-Sunday week)."""
    SCHEMA: ClassVar[str] = WEEKLY_ACCEPTANCE_TOKEN_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = _COMMON_CORE_KEYS | frozenset(
        "week_start_date week_end_date draft_report_evidence_locator operational_decision"
        " predecessor_weekly_token_locator".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "weekly_acceptance_token"
    _PREDECESSOR_FIELD: ClassVar[str] = "predecessor_weekly_token_locator"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        **_COMMON_LOCATOR_FIELDS,
        "draft_report_evidence_locator": REPORT_EXECUTION_SCHEMA,
    })
    token_id: str
    migration_run_context_locator: ArtifactLocator
    acceptance_profile_locator: ArtifactLocator
    business_calendar_locator: ArtifactLocator
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    certified_fingerprint_digest: str
    week_start_date: str
    week_end_date: str
    draft_report_evidence_locator: ArtifactLocator
    operator_principal_ref: str
    operational_decision: str
    decided_at_utc: str
    predecessor_weekly_token_locator: ArtifactLocator | None
    operational_read_evidence_locators: tuple[ArtifactLocator, ...]
    operational_read_effect_proof_locators: tuple[ArtifactLocator, ...]
    operational_read_effect_proof_set_digest: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _validate_common(self, label)
        self._validate_week(label)
        _typed_locator(self.draft_report_evidence_locator, field_name=f"{label}.draft_report_evidence_locator", expected_type=REPORT_EXECUTION_SCHEMA)
        require_acceptance_decision(self.operational_decision, field_name=f"{label}.operational_decision")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)
        _validate_predecessor(self, self._PREDECESSOR_FIELD, label)

    def _validate_week(self, label: str) -> None:
        start = require_iso_date(self.week_start_date, field_name=f"{label}.week_start_date")
        end = require_iso_date(self.week_end_date, field_name=f"{label}.week_end_date")
        if start.weekday() != 0:
            raise ClosedValidationError(f"{label}.week_start_date: must be a Monday, got {self.week_start_date!r}")
        if end.weekday() != 6:
            raise ClosedValidationError(f"{label}.week_end_date: must be a Sunday, got {self.week_end_date!r}")
        if end != start + datetime.timedelta(days=6):
            raise ClosedValidationError(f"{label}.week_end_date: must equal week_start_date + 6 days")

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> WeeklyAcceptanceToken:
        token: WeeklyAcceptanceToken = _parse_token(cls, data, require_signed=require_signed)
        return token

    def to_dict(self) -> dict[str, Any]:
        return _P1EnvelopeBase.to_dict(self)

    def locator(self) -> ArtifactLocator:
        return ArtifactLocator.for_canonical_bytes(self.SCHEMA, canonicalize_jcs(self.to_dict()))


__all__ = [
    "ACCEPTANCE_DECISIONS", "ACCEPTANCE_PROFILE_SCHEMA", "BUSINESS_CALENDAR_SCHEMA", "DAILY_ACCEPTANCE_TOKEN_SCHEMA",
    "LIVE_CERTIFICATION_HEAD_SCHEMA", "REPORT_EXECUTION_SCHEMA", "SEAM_PARITY_RECORD_SCHEMA",
    "WEEKLY_ACCEPTANCE_TOKEN_SCHEMA", "DailyAcceptanceToken", "WeeklyAcceptanceToken",
    "operational_read_effect_proof_set_digest", "require_acceptance_decision", "require_iso_date",
]
