"""NON-PRODUCTION shared contract for single read-only readback after uncertain confirmation."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Generic, TypeVar

_R = TypeVar("_R")
_T = TypeVar("_T")


class ReadbackOutcome(Enum):
    """Normalized read-only outcome after an uncertain write or commit."""

    NOT_APPLIED = "not_applied"
    PENDING = "pending"
    APPLIED = "applied"
    DIVERGENT = "divergent"


@dataclass(frozen=True, slots=True)
class ReadbackObservation(Generic[_T]):
    """Immutable read-only observation; carries evidence only and never authorizes retry or effect."""

    outcome: ReadbackOutcome
    evidence: _T


def observe_once(
    read: Callable[[], _R],
    classify: Callable[[_R], ReadbackObservation[_T]],
) -> ReadbackObservation[_T]:
    """Run ``read`` at most once and classify the observed state without writing or catching errors."""
    snapshot = read()
    result = classify(snapshot)
    if type(result) is not ReadbackObservation or type(result.outcome) is not ReadbackOutcome:
        raise TypeError("readback: classifier must return ReadbackObservation[ReadbackOutcome]")
    return result


__all__ = ["ReadbackObservation", "ReadbackOutcome", "observe_once"]
