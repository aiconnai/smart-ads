"""Real instances of the seven Subproject-13 P1 envelopes for descriptor parity tests."""
from __future__ import annotations

from typing import Any

from smart_ads.contracts.shadow_acceptance import DailyAcceptanceToken, WeeklyAcceptanceToken
from smart_ads.contracts.shadow_calendar import AcceptanceProfile, BusinessCalendar
from smart_ads.contracts.shadow_proof_set import (
    OperationalReadProofSet,
    ShadowAcceptanceRecord,
    ShadowModeActivationResult,
)
from tests.contract import test_shadow_acceptance_contracts as _acc
from tests.contract import test_shadow_calendar_contracts as _cal
from tests.contract import test_shadow_proof_set_contracts as _proof

S13_P1_TYPES: tuple[type[Any], ...] = (
    BusinessCalendar,
    AcceptanceProfile,
    DailyAcceptanceToken,
    WeeklyAcceptanceToken,
    ShadowModeActivationResult,
    OperationalReadProofSet,
    ShadowAcceptanceRecord,
)


def s13_instances() -> dict[str, Any]:
    """Build one valid, unsigned-integrity instance per Subproject-13 schema."""
    integrity = {"integrity": _proof._integrity(signed=False)}
    parsed = (
        BusinessCalendar.from_dict({**_cal._calendar_core(), **integrity}),
        AcceptanceProfile.from_dict({**_cal._profile_core(), **integrity}),
        DailyAcceptanceToken.from_dict({**_acc._daily_core(), **integrity}),
        WeeklyAcceptanceToken.from_dict({**_acc._weekly_core(), **integrity}),
        ShadowModeActivationResult.from_dict({**_proof._activation_core(), **integrity}),
        OperationalReadProofSet.from_dict({**_proof._proof_set_core(), **integrity}),
        ShadowAcceptanceRecord.from_dict({**_proof._acceptance_core(), **integrity}),
    )
    return {type(obj).SCHEMA: obj for obj in parsed}
