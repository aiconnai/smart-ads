"""Closed P1 business calendar and acceptance profile contracts (Subprojeto 13, Wave 1A)."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import datetime
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, ClassVar, Final

from smart_ads.contracts.activation_reconciliation import (
    RUN_CONTEXT_SCHEMA, require_literal_true, require_prefixed_ref, require_sha256, require_utc_micros,
)
from smart_ads.contracts.effects import (
    _loc_from, _P1EnvelopeBase, _require_json_list, _safe_int, _split_p1_envelope,
    _strict_id, _strict_str, _typed_locator, _verify_p1_integrity,
)
from smart_ads.contracts.jcs import ADR_P1_DOMAIN_PREFIXES, ArtifactLocator, P1Integrity
from smart_ads.contracts.numerics import PHASE1_BASE_METRICS
from smart_ads.contracts.scalars import _ISO_DATE_RE, ClosedValidationError

REPORTING_TIMEZONE: Final[str] = "America/Sao_Paulo"
BUSINESS_CALENDAR_SCHEMA: Final[str] = "smart_ads/business_calendar/v1"
ACCEPTANCE_PROFILE_SCHEMA: Final[str] = "smart_ads/acceptance_profile/v1"
LIVE_CERTIFICATION_HEAD_SCHEMA: Final[str] = "smart_ads/live_certification_head/v1"
ACCEPTANCE_METRIC_SET: Final[tuple[str, ...]] = tuple(sorted(PHASE1_BASE_METRICS))
_ONE_DAY: Final[datetime.timedelta] = datetime.timedelta(days=1)


def require_iso_date(value: object, *, field_name: str) -> datetime.date:
    """Exact ``str`` holding a proleptic Gregorian ``YYYY-MM-DD`` date (ASCII digits); returns the parsed date."""
    checked = _strict_str(value, field_name=field_name)
    if _ISO_DATE_RE.fullmatch(checked) is None:
        raise ClosedValidationError(f"{field_name}: expected YYYY-MM-DD, got {checked!r}")
    try:
        return datetime.date.fromisoformat(checked)
    except ValueError:
        raise ClosedValidationError(f"{field_name}: invalid calendar date {checked!r}") from None


def _require_timezone(value: object, *, field_name: str) -> str:
    if _strict_str(value, field_name=field_name) != REPORTING_TIMEZONE:
        raise ClosedValidationError(f"{field_name}: expected {REPORTING_TIMEZONE!r}, got {value!r}")
    return REPORTING_TIMEZONE


def _require_sequence(values: object, *, field_name: str) -> tuple[Any, ...]:
    if type(values) not in (list, tuple):
        raise ClosedValidationError(f"{field_name}: expected list or tuple, got {type(values).__name__}")
    return tuple(values)  # type: ignore[arg-type]


def _ascending_dates(values: object, *, field_name: str, allow_empty: bool) -> tuple[tuple[str, ...], tuple[datetime.date, ...]]:
    raw = _require_sequence(values, field_name=field_name)
    if not raw and not allow_empty:
        raise ClosedValidationError(f"{field_name}: must not be empty")
    parsed = tuple(require_iso_date(v, field_name=f"{field_name}[{i}]") for i, v in enumerate(raw))
    for idx in range(1, len(parsed)):
        if parsed[idx - 1] >= parsed[idx]:
            raise ClosedValidationError(f"{field_name}[{idx}]: dates must be strictly ascending and unique")
    return raw, parsed


def _require_exact_partition(
    start: datetime.date, end: datetime.date, business: tuple[datetime.date, ...], non_business: tuple[datetime.date, ...], *, label: str,
) -> None:
    span = (end - start).days + 1
    if len(business) + len(non_business) != span:
        raise ClosedValidationError(f"{label}: business_dates + non_business_dates must cover exactly {span} days")
    merged = sorted(business + non_business)
    expected = start
    for day in merged:
        if day != expected:
            raise ClosedValidationError(f"{label}: coverage is not an exact disjoint partition at {expected.isoformat()}")
        expected = expected + _ONE_DAY


def _sorted_principal_refs(values: object, *, field_name: str) -> tuple[str, ...]:
    raw = _require_sequence(values, field_name=field_name)
    if not raw:
        raise ClosedValidationError(f"{field_name}: must not be empty")
    refs = tuple(require_prefixed_ref(v, field_name=f"{field_name}[{i}]", prefix="principal") for i, v in enumerate(raw))
    keys = [ref.encode("utf-8") for ref in refs]
    for idx in range(1, len(keys)):
        if keys[idx - 1] >= keys[idx]:
            raise ClosedValidationError(f"{field_name}[{idx}]: must be strictly sorted unique by raw UTF-8 bytes")
    return refs


def _require_metric_set(values: object, *, field_name: str) -> tuple[str, ...]:
    raw = _require_sequence(values, field_name=field_name)
    items = tuple(_strict_str(v, field_name=f"{field_name}[{i}]") for i, v in enumerate(raw))
    if items != ACCEPTANCE_METRIC_SET:
        raise ClosedValidationError(f"{field_name}: expected exactly {list(ACCEPTANCE_METRIC_SET)!r}")
    return items


@dataclass(frozen=True, slots=True)
class BusinessCalendar(_P1EnvelopeBase):
    """Closed P1 `smart_ads/business_calendar/v1` envelope: exact business/non-business day partition."""
    SCHEMA: ClassVar[str] = BUSINESS_CALENDAR_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema calendar_id timezone covered_start_date covered_end_date business_dates"
        " non_business_dates complete_coverage".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "business_calendar"
    calendar_id: str
    timezone: str
    covered_start_date: str
    covered_end_date: str
    business_dates: tuple[str, ...]
    non_business_dates: tuple[str, ...]
    complete_coverage: bool
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.calendar_id, field_name=f"{label}.calendar_id")
        _require_timezone(self.timezone, field_name=f"{label}.timezone")
        start = require_iso_date(self.covered_start_date, field_name=f"{label}.covered_start_date")
        end = require_iso_date(self.covered_end_date, field_name=f"{label}.covered_end_date")
        if start > end:
            raise ClosedValidationError(f"{label}: covered_start_date must not be after covered_end_date")
        biz_raw, biz = _ascending_dates(self.business_dates, field_name=f"{label}.business_dates", allow_empty=False)
        non_raw, non = _ascending_dates(self.non_business_dates, field_name=f"{label}.non_business_dates", allow_empty=True)
        object.__setattr__(self, "business_dates", biz_raw)
        object.__setattr__(self, "non_business_dates", non_raw)
        require_literal_true(self.complete_coverage, field_name=f"{label}.complete_coverage")
        _require_exact_partition(start, end, biz, non, label=label)
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    def is_consecutive_business_dates(self, dates: Sequence[str]) -> bool:
        """True iff ``dates`` is a non-empty exact adjacent slice of ``business_dates``."""
        if isinstance(dates, (str, bytes)) or not isinstance(dates, Sequence):
            return False
        wanted = tuple(dates)
        if not wanted or any(type(d) is not str for d in wanted) or wanted[0] not in self.business_dates:
            return False
        start = self.business_dates.index(wanted[0])
        return self.business_dates[start:start + len(wanted)] == wanted

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> BusinessCalendar:
        m, integrity = _split_p1_envelope(data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls._LABEL, require_signed=require_signed)
        return cls(
            calendar_id=m["calendar_id"],
            timezone=m["timezone"],
            covered_start_date=m["covered_start_date"],
            covered_end_date=m["covered_end_date"],
            business_dates=tuple(_require_json_list(m, "business_dates", label=cls._LABEL)),
            non_business_dates=tuple(_require_json_list(m, "non_business_dates", label=cls._LABEL)),
            complete_coverage=m["complete_coverage"],
            integrity=integrity,
        )


@dataclass(frozen=True, slots=True)
class AcceptanceProfile(_P1EnvelopeBase):
    """Closed P1 `smart_ads/acceptance_profile/v1` envelope binding calendar, metrics, operators and certification."""
    SCHEMA: ClassVar[str] = ACCEPTANCE_PROFILE_SCHEMA
    P1_DOMAIN_PREFIX: ClassVar[str] = ADR_P1_DOMAIN_PREFIXES[SCHEMA]
    CORE_KEYS: ClassVar[frozenset[str]] = frozenset(
        "$schema profile_id migration_run_context_locator business_calendar_locator business_calendar_digest"
        " reporting_timezone metric_set parity_rules_digest operator_roles live_certification_head_locator"
        " live_certification_head_epoch certified_fingerprint_digest issued_at_utc valid_until_utc".split()
    )
    KEYS: ClassVar[frozenset[str]] = CORE_KEYS | {"integrity"}
    _LABEL: ClassVar[str] = "acceptance_profile"
    _LOCATOR_FIELDS: ClassVar[Mapping[str, str | None]] = MappingProxyType({
        "migration_run_context_locator": RUN_CONTEXT_SCHEMA,
        "business_calendar_locator": BUSINESS_CALENDAR_SCHEMA,
        "live_certification_head_locator": LIVE_CERTIFICATION_HEAD_SCHEMA,
    })
    profile_id: str
    migration_run_context_locator: ArtifactLocator
    business_calendar_locator: ArtifactLocator
    business_calendar_digest: str
    reporting_timezone: str
    metric_set: tuple[str, ...]
    parity_rules_digest: str
    operator_roles: tuple[str, ...]
    live_certification_head_locator: ArtifactLocator
    live_certification_head_epoch: int
    certified_fingerprint_digest: str
    issued_at_utc: str
    valid_until_utc: str
    integrity: P1Integrity | None = None

    def __post_init__(self) -> None:
        label = self._LABEL
        _strict_id(self.profile_id, field_name=f"{label}.profile_id")
        for name, expected_type in self._LOCATOR_FIELDS.items():
            _typed_locator(getattr(self, name), field_name=f"{label}.{name}", expected_type=expected_type)
        require_sha256(self.business_calendar_digest, field_name=f"{label}.business_calendar_digest")
        _require_timezone(self.reporting_timezone, field_name=f"{label}.reporting_timezone")
        object.__setattr__(self, "metric_set", _require_metric_set(self.metric_set, field_name=f"{label}.metric_set"))
        require_sha256(self.parity_rules_digest, field_name=f"{label}.parity_rules_digest")
        roles = _sorted_principal_refs(self.operator_roles, field_name=f"{label}.operator_roles")
        object.__setattr__(self, "operator_roles", roles)
        _safe_int(self.live_certification_head_epoch, field_name=f"{label}.live_certification_head_epoch", minimum=1)
        require_sha256(self.certified_fingerprint_digest, field_name=f"{label}.certified_fingerprint_digest")
        issued = require_utc_micros(self.issued_at_utc, field_name=f"{label}.issued_at_utc")
        valid_until = require_utc_micros(self.valid_until_utc, field_name=f"{label}.valid_until_utc")
        if issued >= valid_until:
            raise ClosedValidationError(f"{label}: issued_at_utc must precede valid_until_utc")
        _verify_p1_integrity(self.integrity, self.to_dict, label=label)

    @classmethod
    def from_dict(cls, data: object, *, require_signed: bool = False) -> AcceptanceProfile:
        m, integrity = _split_p1_envelope(data, core_keys=cls.CORE_KEYS, schema=cls.SCHEMA, label=cls._LABEL, require_signed=require_signed)
        locators = {name: _loc_from(m, name, expected) for name, expected in cls._LOCATOR_FIELDS.items()}
        lists = {name: tuple(_require_json_list(m, name, label=cls._LABEL)) for name in ("metric_set", "operator_roles")}
        scalars = {
            name: m[name] for name in cls.CORE_KEYS
            if name != "$schema" and name not in locators and name not in lists
        }
        return cls(**locators, **lists, **scalars, integrity=integrity)


__all__ = [
    "ACCEPTANCE_METRIC_SET", "ACCEPTANCE_PROFILE_SCHEMA", "BUSINESS_CALENDAR_SCHEMA", "LIVE_CERTIFICATION_HEAD_SCHEMA",
    "REPORTING_TIMEZONE", "AcceptanceProfile", "BusinessCalendar", "require_iso_date",
]
